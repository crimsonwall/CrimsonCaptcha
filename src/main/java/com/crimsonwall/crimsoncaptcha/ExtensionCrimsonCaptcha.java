/*
 * CrimsonCaptcha - Anti-Automation Control Verification for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsoncaptcha;

import com.crimsonwall.crimsoncaptcha.alert.FindingType;
import org.zaproxy.zap.ZAP;
import org.zaproxy.zap.eventBus.Event;
import org.zaproxy.zap.eventBus.EventConsumer;
import org.zaproxy.zap.extension.alert.AlertEventPublisher;
import com.crimsonwall.crimsoncaptcha.alert.CaptchaAlertHelper;
import com.crimsonwall.crimsoncaptcha.api.CrimsonCaptchaAPI;
import com.crimsonwall.crimsoncaptcha.catalog.ControlStore;
import com.crimsonwall.crimsoncaptcha.catalog.DetectionCatalog;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.catalog.VendorDefinition;
import com.crimsonwall.crimsoncaptcha.config.CaptchaConfig;
import com.crimsonwall.crimsoncaptcha.config.CaptchaOptionsParam;
import com.crimsonwall.crimsoncaptcha.detect.ControlFingerprinter;
import com.crimsonwall.crimsoncaptcha.test.RequestMutator;
import com.crimsonwall.crimsoncaptcha.test.BaselineHeuristics;
import com.crimsonwall.crimsoncaptcha.test.CaptchaTestEngine;
import com.crimsonwall.crimsoncaptcha.test.ResponseComparator;
import com.crimsonwall.crimsoncaptcha.state.SessionStateStore;
import com.crimsonwall.crimsoncaptcha.test.ResponseFingerprint;
import com.crimsonwall.crimsoncaptcha.test.TestingService;
import com.crimsonwall.crimsoncaptcha.test.TestRunResult;
import com.crimsonwall.crimsoncaptcha.token.CapturedToken;
import com.crimsonwall.crimsoncaptcha.token.TokenStore;
import com.crimsonwall.crimsoncaptcha.ui.CrimsonCaptchaPanel;
import com.crimsonwall.crimsoncaptcha.ui.OptionsCaptchaPanel;
import com.crimsonwall.crimsoncaptcha.ui.PopupMenuSetBaseline;
import com.crimsonwall.crimsoncaptcha.ui.PopupMenuTestForm;
import java.net.URI;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.Timer;
import java.util.TimerTask;
import javax.swing.ImageIcon;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control.Mode;
import org.parosproxy.paros.extension.AbstractPanel;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.extension.SessionChangedListener;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.parosproxy.paros.view.AbstractParamPanel;
import org.zaproxy.zap.network.HttpSenderListener;
import org.zaproxy.zap.utils.DisplayUtils;

/**
 * Main extension entry point for CrimsonCaptcha.
 *
 * <p>Wires the detection catalog, the passive control-detection rule, the active
 * enforcement-verification rule, token capture from proxied submissions, the work panel, the
 * options panel and the context-menu trigger.
 */
public final class ExtensionCrimsonCaptcha extends ExtensionAdaptor implements HttpSenderListener {

    private static final Logger LOGGER = LogManager.getLogger(ExtensionCrimsonCaptcha.class);

    public static final String NAME = "ExtensionCrimsonCaptcha";

    protected static final String PREFIX = "crimsoncaptcha";

    /** Marker set on replayed messages so they are never treated as genuine submissions. */
    public static final String REPLAY_MARKER = "CrimsonCaptcha";

    private volatile CaptchaConfig captchaConfig;
    private volatile DetectionCatalog catalog;
    private volatile ControlFingerprinter fingerprinter;
    private volatile ControlStore controlStore;
    private volatile TokenStore tokenStore;
    private volatile CaptchaAlertHelper alertHelper;
    private volatile CrimsonCaptchaPanel panel;
    private volatile OptionsCaptchaPanel optionsPanel;
    private volatile TestingService testingService;
    private volatile CaptchaOptionsParam optionsParam;

    /** In-flight proxied submissions awaiting their response (identity-keyed). */
    private final Map<HttpMessage, PendingCapture> pendingResponses =
            java.util.Collections.synchronizedMap(new IdentityHashMap<>());

    private static final long PENDING_MAX_AGE_MS = 10 * 60 * 1000L;

    /** A proxied submission awaiting its response; tokens are captured only on success. */
    private static final class PendingCapture {
        final String key;
        final String tokenValue;
        final LinkedHashMap<String, String> familyValues;
        final int historyId;
        final long timestamp = System.currentTimeMillis();

        final LinkedHashMap<String, String> fields;
        final FormControlRecord.BodyType bodyType;
        final HttpMessage template;

        PendingCapture(
                String key,
                String tokenValue,
                LinkedHashMap<String, String> familyValues,
                int historyId,
                LinkedHashMap<String, String> fields,
                FormControlRecord.BodyType bodyType,
                HttpMessage template) {
            this.key = key;
            this.tokenValue = tokenValue;
            this.familyValues = familyValues;
            this.historyId = historyId;
            this.fields = fields;
            this.bodyType = bodyType;
            this.template = template;
        }
    }

    private static ImageIcon cachedIcon;

    /** Debounced persistence of catalogue/tokens/results into per-session JSON. */
    private final Timer stateSaveTimer = new Timer("CrimsonCaptcha-StateSaver", true);
    private volatile TimerTask pendingSaveTask;
    private volatile boolean loadingState;

    /** The session that owns the state in memory. */
    private volatile long activeSessionId = -1;

    /** The session file of the state in memory. Empty text for a session with no file. */
    private volatile String activeSessionFile = "";

    /** Shows if a session change was a save or an open. */
    private final SessionData sessionData = new SessionData();

    /** Test-key alerts already raised. The passive rule is copied for each message. */
    private final Set<String> raisedTestKeys = ConcurrentHashMap.newKeySet();

    // The alert address of each reported test key. A deleted alert removes its key.
    private final Map<String, String> testKeyUris = new ConcurrentHashMap<>();

    private final EventConsumer alertConsumer = this::alertEvent;

    /**
     * Records a test key before its alert is raised.
     *
     * @return {@code false} when this session already has the alert
     */
    public boolean addTestKey(String key, String uri) {
        if (!raisedTestKeys.add(key)) {
            return false;
        }
        testKeyUris.put(key, uri);
        return true;
    }

    // Forgets a reported finding when the user deletes its alert. The add-on can then raise it again.
    private void alertEvent(Event event) {
        String type = event.getEventType();
        if (AlertEventPublisher.ALL_ALERTS_REMOVED_EVENT.equals(type)) {
            raisedTestKeys.clear();
            testKeyUris.clear();
            getAlertHelper().clearDedup();
        } else if (AlertEventPublisher.ALERT_REMOVED_EVENT.equals(type)) {
            Map<String, String> alert = event.getParameters();
            String pluginId = alert.get(AlertEventPublisher.PLUGIN_ID);
            String uri = alert.get(AlertEventPublisher.URI);
            if (String.valueOf(FindingType.TEST_KEY.pluginId()).equals(pluginId)) {
                testKeyUris.forEach(
                        (key, keyUri) -> {
                            if (keyUri.equals(uri)) {
                                raisedTestKeys.remove(key);
                                testKeyUris.remove(key);
                            }
                        });
            }
            if (String.valueOf(FindingType.ACTIVE_PLUGIN_ID).equals(pluginId)) {
                getAlertHelper().forget(uri, alert.get(AlertEventPublisher.NAME));
            }
        }
    }

    public Set<String> getRaisedTestKeys() {
        return raisedTestKeys;
    }

    // The path of a login page. The query is not part of the match.
    private static final java.util.regex.Pattern LOGIN_LOCATION =
            java.util.regex.Pattern.compile("(?i)^[^?#]*(?:log-?in|sign-?in|/auth(?![a-z]))");

    public ExtensionCrimsonCaptcha() {
        super(NAME);
        setI18nPrefix(PREFIX);
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);
        CaptchaTestEngine.openEvents();

        getControlStore();
        getTokenStore();
        getControlStore().addListener(this::saveSessionStateSoon);

        // The passive and active rules are registered through the add-on manifest
        // (pscanrules/ascanrules); ZAP loads them with the extension resolved lazily.
        extensionHook.addHttpSenderListener(this);
        ZAP.getEventBus()
                .registerConsumer(
                        alertConsumer, AlertEventPublisher.getPublisher().getPublisherName());
        optionsParam = new CaptchaOptionsParam(getCaptchaConfig());
        extensionHook.addOptionsParamSet(optionsParam);
        CrimsonCaptchaAPI api = new CrimsonCaptchaAPI(this);
        api.addApiOptions(optionsParam);
        extensionHook.addApiImplementor(api);

        if (hasView()) {
            extensionHook.getHookView().addWorkPanel((AbstractPanel) getPanel());
            extensionHook.getHookView().addOptionPanel((AbstractParamPanel) getOptionsPanel());
            extensionHook.getHookMenu().addPopupMenuItem(new PopupMenuTestForm(this));
            extensionHook.getHookMenu().addPopupMenuItem(new PopupMenuSetBaseline(this));
        }

        extensionHook.addSessionListener(
                new SessionChangedListener() {
                    @Override
                    public void sessionChanged(Session session) {
                        switchSession(
                                session == null ? -1 : session.getSessionId(),
                                SessionData.fileOf(session),
                                sessionData.isSame(session));
                    }

                    @Override
                    public void sessionAboutToChange(Session session) {
                        // ZAP usually passes null here, so use the remembered id.
                        cancelPendingSave();
                        saveSessionStateNow(activeSessionId);
                        sessionData.remember(Model.getSingleton().getSession());
                    }

                    @Override
                    public void sessionScopeChanged(Session session) {
                        // no-op
                    }

                    @Override
                    public void sessionModeChanged(Mode mode) {
                        // no-op
                    }
                });

        Session current = null;
        try {
            current = Model.getSingleton().getSession();
        } catch (RuntimeException e) {
            LOGGER.debug("No active session at hook time", e);
        }
        if (current != null) {
            activeSessionId = current.getSessionId();
            activeSessionFile = SessionData.fileOf(current);
            sessionData.remember(current);
            loadSessionState(current.getSessionId());
        }

        LOGGER.info("Crimson Captcha extension hooked successfully");
    }

    // --- per-session state persistence ---------------------------------------

    /** Moves the in-memory state to the session with this id. */
    void switchSession(long newId) {
        switchSession(newId, activeSessionFile, true);
    }

    /**
     * Moves the in-memory state to a session. The same data with the same ID is a save. A "Save
     * as" copy has the ID of its original, so the ID is not enough.
     */
    private void switchSession(long newId, String newFile, boolean sameData) {
        if (newId >= 0 && newId == activeSessionId && sameData) {
            // ZAP also calls this after a session save. Keep the state.
            if (newFile.equals(activeSessionFile)) {
                saveSessionStateSoon();
            } else {
                // "Save as": write the state of the copy now.
                activeSessionFile = newFile;
                saveSessionStateNow(newId);
            }
            return;
        }
        cancelPendingSave();
        // New session: drop the per-session catalog, tokens and dedup state.
        // Then restore the saved state of the new session.
        loadingState = true;
        try {
            pendingResponses.clear();
            getTokenStore().archiveCurrentSession();
            getAlertHelper().clearDedup();
            raisedTestKeys.clear();
            testKeyUris.clear();
            getControlStore().clear();
            activeSessionId = newId;
            activeSessionFile = newFile;
        } finally {
            loadingState = false;
        }
        if (testingService != null) {
            testingService.cancel();
            testingService.clearResults();
        }
        CrimsonCaptchaPanel p = panel;
        if (p != null) {
            p.sessionReset();
        }
        loadSessionState(newId);
    }

    /** Schedules a debounced save of the catalogue, tokens and outcomes. */
    public void saveSessionStateSoon() {
        if (loadingState) {
            return;
        }
        long sessionId = activeSessionId;
        if (sessionId < 0) {
            return;
        }
        synchronized (this) {
            // Do not restart a timer that waits. Steady traffic would then block every save.
            if (pendingSaveTask != null) {
                return;
            }
            pendingSaveTask =
                    new TimerTask() {
                        @Override
                        public void run() {
                            synchronized (ExtensionCrimsonCaptcha.this) {
                                pendingSaveTask = null;
                            }
                            // Skip the save when the session changed in the meantime.
                            if (sessionId == activeSessionId) {
                                saveSessionStateNow(sessionId);
                            }
                        }
                    };
            try {
                stateSaveTimer.schedule(pendingSaveTask, 1500L);
            } catch (IllegalStateException ignored) {
                // Timer cancelled during unload.
            }
        }
    }

    private synchronized void cancelPendingSave() {
        if (pendingSaveTask != null) {
            pendingSaveTask.cancel();
            pendingSaveTask = null;
        }
    }

    /** Saves the current session state immediately (best effort). */
    public void saveSessionStateNow() {
        long sessionId = activeSessionId;
        if (sessionId >= 0) {
            saveSessionStateNow(sessionId);
        }
    }

    private void saveSessionStateNow(long sessionId) {
        if (loadingState || sessionId < 0) {
            return;
        }
        Path file = stateFile(sessionId, activeSessionFile);
        if (file == null) {
            return;
        }
        try {
            Map<String, TestRunResult> results =
                    testingService == null
                            ? Map.of()
                            : testingService.snapshotResults();
            SessionStateStore.save(file, getControlStore().all(), getTokenStore(), results);
            // A session file that was moved, or a snapshot, has no file of its own. It uses
            // the file of the ID.
            Path shared = stateFile(sessionId, "");
            if (!file.equals(shared)) {
                SessionStateStore.save(shared, getControlStore().all(), getTokenStore(), results);
            }
        } catch (Exception e) {
            LOGGER.debug("Could not persist Crimson Captcha session state", e);
        }
    }

    private void loadSessionState(long sessionId) {
        if (sessionId < 0) {
            return;
        }
        Path file = stateFile(sessionId, activeSessionFile);
        if (file == null) {
            return;
        }
        if (!Files.exists(file)) {
            file = stateFile(sessionId, "");
        }
        loadingState = true;
        try {
            // Remove tokens from old session files. Saved tester data stays.
            // Do not clean the file of the session that opens now.
            SessionStateStore.pruneOldSessions(file.getParent(), 20, file);
            SessionStateStore.Snapshot snapshot = SessionStateStore.load(file);
            for (FormControlRecord record : snapshot.records) {
                getControlStore().upsert(record);
            }
            for (CapturedToken token : snapshot.tokens) {
                getTokenStore().restore(token);
            }
            CrimsonCaptchaPanel p = panel;
            if (p != null) {
                p.restoreResults(snapshot.results);
            } else {
                getTestingService().restoreResults(snapshot.results);
            }
            if (!snapshot.records.isEmpty() || !snapshot.results.isEmpty()) {
                LOGGER.info(
                        "Restored Crimson Captcha session state: {} record(s), {} result(s)",
                        snapshot.records.size(),
                        snapshot.results.size());
            }
        } catch (Exception e) {
            LOGGER.warn("Could not restore Crimson Captcha session state", e);
        } finally {
            loadingState = false;
        }
    }


    private static Path stateFile(long sessionId, String sessionFile) {
        try {
            String home = Constant.getZapHome();
            if (home == null || home.isBlank()) {
                return null;
            }
            return Path.of(
                    home,
                    "crimsoncaptcha",
                    "sessions",
                    SessionData.stateName(sessionId, sessionFile));
        } catch (RuntimeException e) {
            return null;
        }
    }

    // --- HttpSenderListener: genuine-submission capture -----------------------

    @Override
    public int getListenerOrder() {
        return 10;
    }

    @Override
    public void onHttpRequestSend(HttpMessage msg, int initiator, HttpSender sender) {
        if (initiator != HttpSender.PROXY_INITIATOR
                || msg == null
                || msg.getRequestHeader() == null
                || REPLAY_MARKER.equals(msg.getUserObject())) {
            return;
        }
        try {
            FormControlRecord record = getControlStore().findByMessage(msg);
            if (record == null) {
                // Structured-API surfaces: catalogue endpoints whose request carries a token field.
                record = adHocRecordAutomatic(msg);
            }
            if (record == null) {
                return;
            }
            boolean structural =
                    !record.getHoneypotFields().isEmpty() || !record.getTimeTrapFields().isEmpty();
            if (record.getTokenField() == null
                    && record.getTokenHeader() == null
                    && record.getTokenCookie() == null) {
                // The challenge token may travel in a header/cookie the page scan could not see.
                String discovered = discoverHeaderCarrier(record, msg);
                if (discovered == null) {
                    discovered = discoverCookieCarrier(record, msg);
                }
                if (discovered == null && !structural) {
                    return;
                }
            }
            String value = tokenValueOf(msg, record);
            boolean hasToken = value != null && !value.isEmpty();
            if (!hasToken && !structural) {
                return;
            }
            int historyId =
                    msg.getHistoryRef() == null ? 0 : msg.getHistoryRef().getHistoryId();
            // Fields, template, token and baseline are adopted only after a successful response.
            LinkedHashMap<String, String> fields = new LinkedHashMap<>();
            for (String name : RequestMutator.fieldNames(msg)) {
                fields.put(name, RequestMutator.getFieldValue(msg, name));
            }
            LinkedHashMap<String, String> familyValues = new LinkedHashMap<>();
            if (record.getTokenField() != null && hasToken) {
                VendorDefinition vendor = getCatalog().byId(record.getVendorId()).orElse(null);
                for (String name : RequestMutator.fieldNames(msg)) {
                    if (name.equals(record.getTokenField())
                            || (vendor != null && vendor.matchesTokenField(leafOf(name)))) {
                        String v = RequestMutator.getFieldValue(msg, name);
                        if (v != null && !v.isEmpty()) {
                            familyValues.put(name, v);
                        }
                    }
                }
                if (!familyValues.containsKey(record.getTokenField())) {
                    familyValues.put(record.getTokenField(), value);
                }
            }
            prunePending();
            pendingResponses.put(
                    msg,
                    new PendingCapture(
                            record.getKey(),
                            hasToken ? value : null,
                            familyValues,
                            historyId,
                            fields,
                            bodyTypeOf(msg),
                            msg.cloneAll()));
            getControlStore().refresh();
        } catch (Exception e) {
            LOGGER.debug("Token capture failed", e);
        }
    }

    private static FormControlRecord.BodyType bodyTypeOf(HttpMessage msg) {
        if (RequestMutator.isJsonBody(msg)) {
            return FormControlRecord.BodyType.JSON;
        }
        if (RequestMutator.isMultipartBody(msg)) {
            return FormControlRecord.BodyType.MULTIPART;
        }
        if (RequestMutator.isFormBody(msg)) {
            return FormControlRecord.BodyType.FORM;
        }
        return FormControlRecord.BodyType.OTHER;
    }

    /** Reads the primary token value from whichever carrier the record uses. */
    private static String tokenValueOf(HttpMessage msg, FormControlRecord record) {
        String value = RequestMutator.getToken(msg, record.getTokenField(), record.getTokenHeader());
        if (value == null && record.getTokenCookie() != null) {
            value = RequestMutator.getCookie(msg, record.getTokenCookie());
        }
        return value;
    }

    private static String leafOf(String name) {
        int dot = name.lastIndexOf('.');
        return dot >= 0 ? name.substring(dot + 1) : name;
    }

    private void prunePending() {
        long cutoff = System.currentTimeMillis() - PENDING_MAX_AGE_MS;
        synchronized (pendingResponses) {
            Iterator<Map.Entry<HttpMessage, PendingCapture>> it =
                    pendingResponses.entrySet().iterator();
            while (it.hasNext()) {
                if (it.next().getValue().timestamp < cutoff) {
                    it.remove();
                }
            }
        }
    }

    private static boolean isFormToken(VendorDefinition vendor) {
        return !vendor.isReportOnly() && !vendor.isMultiUseToken();
    }

    /**
     * Finds a catalog vendor whose token cookie the request carries, recording the carrier on the
     * record so later tests can remove or mutate it.
     *
     * @return the cookie name, or {@code null} when no known token cookie is present
     */
    private String discoverCookieCarrier(FormControlRecord record, HttpMessage msg) {
        for (String cookieName : RequestMutator.cookieNames(msg)) {
            DetectionCatalog.VendorHit owner =
                    getFingerprinter().tokenCookieOwner(cookieName);
            // Edge and multi-use values are not the token of one form.
            if (owner != null && isFormToken(owner.vendor)) {
                record.setTokenCookie(cookieName);
                if (record.getVendorId().isEmpty()) {
                    record.setVendorId(owner.vendor.getId());
                    record.setVendorName(owner.vendor.getVendor());
                    record.setFamily(owner.vendor.getFamily());
                }
                record.setEvidence(cookieName + " (token cookie)");
                return cookieName;
            }
        }
        return null;
    }

    /**
     * Finds a catalog vendor whose token header the request carries, recording the carrier on the
     * record so later tests can remove or mutate it.
     *
     * @return the header name, or {@code null} when no known token header is present
     */
    private String discoverHeaderCarrier(FormControlRecord record, HttpMessage msg) {
        for (org.parosproxy.paros.network.HttpHeaderField h : msg.getRequestHeader().getHeaders()) {
            DetectionCatalog.VendorHit owner = getFingerprinter().tokenHeaderOwner(h.getName());
            // Edge and multi-use values are not the token of one form.
            if (owner != null && isFormToken(owner.vendor)) {
                record.setTokenHeader(h.getName());
                if (record.getVendorId().isEmpty()) {
                    record.setVendorId(owner.vendor.getId());
                    record.setVendorName(owner.vendor.getVendor());
                    record.setFamily(owner.vendor.getFamily());
                }
                record.setEvidence(h.getName() + " (token header)");
                return h.getName();
            }
        }
        return null;
    }

    @Override
    public void onHttpResponseReceive(HttpMessage msg, int initiator, HttpSender sender) {
        PendingCapture pending = pendingResponses.remove(msg);
        if (pending == null || initiator != HttpSender.PROXY_INITIATOR) {
            return;
        }
        FormControlRecord record = getControlStore().get(pending.key);
        if (record == null
                || msg.getResponseHeader() == null
                || msg.getResponseHeader().isEmpty()) {
            return;
        }
        try {
            ResponseFingerprint fp =
                    new ResponseComparator(getCaptchaConfig().compiledStripPatterns())
                            .fingerprint(msg);
            boolean manual =
                    record.getBaselineSource() == FormControlRecord.BaselineSource.MANUAL;
            boolean accepted =
                    BaselineHeuristics.looksSuccessful(msg, fp)
                            && !BaselineHeuristics.showsFormAgain(msg, record);
            // A redirect to a login page shows an expired session.
            // The same redirect in the baseline is the normal success reply.
            boolean lostLogin = isLoginRedirect(msg) && !fp.equals(record.getHappyFingerprint());
            // The manual template must use the current login, not the old one.
            if (manual && !lostLogin) {
                if (record.getRequestTemplate() != null) {
                    if (accepted || fp.equals(record.getHappyFingerprint())) {
                        record.setRequestTemplate(
                                withSessionValues(record.getRequestTemplate(), pending.template));
                        getControlStore().refresh();
                    }
                } else if (fp.equals(record.getHappyFingerprint())) {
                    // The saved state had no template. This reply is equal to the manual baseline.
                    record.setFields(pending.fields);
                    record.setBodyType(pending.bodyType);
                    record.setRequestTemplate(pending.template);
                    getControlStore().refresh();
                }
            }
            if (!accepted) {
                LOGGER.debug(
                        "No baseline from {}. Set the baseline by hand if the submit succeeded.",
                        record.getActionUrl());
                return;
            }
            // A confirmed happy path: adopt the baseline and only now trust captured tokens.
            // A manual baseline and its template are the choice of the tester. Keep them.
            if (!manual || (record.getRequestTemplate() == null && !lostLogin)) {
                record.setFields(pending.fields);
                record.setBodyType(pending.bodyType);
                record.setRequestTemplate(pending.template);
            }
            if (!manual) {
                record.recordBaseline(
                        fp,
                        FormControlRecord.BaselineSource.AUTO,
                        System.currentTimeMillis(),
                        pending.historyId);
            }
            if (pending.tokenValue != null) {
                getTokenStore()
                        .capture(
                                record.getKey(),
                                pending.tokenValue,
                                pending.familyValues,
                                pending.historyId);
            }
            getControlStore().refresh();
        } catch (Exception e) {
            LOGGER.debug("Response baseline capture failed", e);
        }
    }

    // True when the reply redirects to a login page.
    private static boolean isLoginRedirect(HttpMessage msg) {
        String location = msg.getResponseHeader().getHeader("Location");
        return location != null && LOGIN_LOCATION.matcher(location).find();
    }

    // Copies the login headers and CSRF values of a later request into a copy of the template.
    private static HttpMessage withSessionValues(HttpMessage template, HttpMessage latest) {
        HttpMessage copy = template.cloneRequest();
        for (String header : new String[] {"Cookie", "Authorization"}) {
            String value = latest.getRequestHeader().getHeader(header);
            if (value != null) {
                copy.getRequestHeader().setHeader(header, value);
            }
        }
        // Copy only the CSRF headers that the template already has.
        for (org.parosproxy.paros.network.HttpHeaderField h :
                template.getRequestHeader().getHeaders()) {
            String value = latest.getRequestHeader().getHeader(h.getName());
            if (value != null && CaptchaTestEngine.isCsrfHeader(h.getName())) {
                copy.getRequestHeader().setHeader(h.getName(), value);
            }
        }
        List<String> names = RequestMutator.fieldNames(copy);
        for (String name : RequestMutator.fieldNames(latest)) {
            if (names.contains(name) && CaptchaTestEngine.isCsrfField(name)) {
                RequestMutator.setFieldValue(
                        copy, name, RequestMutator.getFieldValue(latest, name));
            }
        }
        copy.getRequestHeader().setContentLength(copy.getRequestBody().length());
        return copy;
    }

    /**
     * Builds a catalog record from a message that itself carries a recognised token field
     * (used for JSON/API surfaces never seen as HTML forms, and for on-the-fly testing).
     *
     * @return the stored record, or {@code null} when the message has no recognised control
     */
    public FormControlRecord adHocRecord(HttpMessage msg) {
        return adHocRecord(msg, false);
    }

    /**
     * Record creation without a user action. Edge cookies are on every request, so a cookie alone,
     * a report-only vendor or a multi-use vendor does not create a record.
     */
    public FormControlRecord adHocRecordAutomatic(HttpMessage msg) {
        return adHocRecord(msg, true);
    }

    private FormControlRecord adHocRecord(HttpMessage msg, boolean automatic) {
        if (msg == null || msg.getRequestHeader() == null) {
            return null;
        }
        List<String> fieldNames = RequestMutator.fieldNames(msg);
        DetectionCatalog.VendorHit owner = null;
        String tokenField = null;
        for (String name : fieldNames) {
            DetectionCatalog.VendorHit hit = getFingerprinter().tokenFieldOwner(name);
            if (hit != null) {
                owner = hit;
                tokenField = name;
                break;
            }
        }
        String tokenHeader = null;
        if (owner == null) {
            for (org.parosproxy.paros.network.HttpHeaderField h :
                    msg.getRequestHeader().getHeaders()) {
                DetectionCatalog.VendorHit hit = getFingerprinter().tokenHeaderOwner(h.getName());
                if (hit != null) {
                    owner = hit;
                    tokenHeader = h.getName();
                    break;
                }
            }
        }
        String tokenCookie = null;
        if (automatic
                && owner != null
                && (owner.vendor.isReportOnly() || owner.vendor.isMultiUseToken())) {
            return null;
        }
        if (owner == null && !automatic) {
            for (String cookieName : RequestMutator.cookieNames(msg)) {
                DetectionCatalog.VendorHit hit = getFingerprinter().tokenCookieOwner(cookieName);
                if (hit != null) {
                    owner = hit;
                    tokenCookie = cookieName;
                    break;
                }
            }
        }
        if (owner == null) {
            return null;
        }

        String urlKey = ControlStore.urlKeyOf(msg);
        String host;
        try {
            host = msg.getRequestHeader().getURI().getHost();
        } catch (org.apache.commons.httpclient.URIException e) {
            LOGGER.debug("Cannot read host for ad-hoc record", e);
            return null;
        }
        FormControlRecord record =
                new FormControlRecord(
                        ControlStore.keyFor(msg.getRequestHeader().getMethod(), urlKey),
                        host,
                        urlKey,
                        msg.getRequestHeader().getMethod(),
                        owner.vendor.getFamily());
        record.setVendorId(owner.vendor.getId());
        record.setVendorName(owner.vendor.getVendor());
        record.setTokenField(tokenField);
        record.setTokenHeader(tokenHeader);
        record.setTokenCookie(tokenCookie);
        record.setReportOnly(owner.vendor.isReportOnly());
        record.setEvidence(
                tokenField != null
                        ? tokenField + " (from request field)"
                        : tokenHeader != null
                                ? tokenHeader + " (from request header)"
                                : tokenCookie + " (from request cookie)");
        if (RequestMutator.isJsonBody(msg)) {
            record.setBodyType(FormControlRecord.BodyType.JSON);
        } else if (RequestMutator.isMultipartBody(msg)) {
            record.setBodyType(FormControlRecord.BodyType.MULTIPART);
        } else if (RequestMutator.isFormBody(msg)) {
            record.setBodyType(FormControlRecord.BodyType.FORM);
        } else {
            record.setBodyType(FormControlRecord.BodyType.OTHER);
        }
        if (msg.getHistoryRef() != null) {
            record.setSourceHistoryId(msg.getHistoryRef().getHistoryId());
        }
        LinkedHashMap<String, String> fields = new LinkedHashMap<>();
        for (String name : fieldNames) {
            fields.put(name, RequestMutator.getFieldValue(msg, name));
        }
        record.setFields(fields);
        // The template keeps headers, cookies and the body layout for the probes.
        record.setRequestTemplate(msg.cloneRequest());
        return getControlStore().upsert(record);
    }

    /**
     * Explicitly marks a history message/response as the happy baseline for its catalogued (or
     * ad-hoc) control. Used by the "Use as happy baseline" history menu so testers do not depend
     * on the success heuristic alone.
     *
     * @return the record key when the baseline was set, or {@code null} if the message does not
     *     map to a control or has no response
     */
    public String setHappyBaseline(HttpMessage msg) {
        if (msg == null
                || msg.getRequestHeader() == null
                || msg.getResponseHeader() == null
                || msg.getResponseHeader().isEmpty()) {
            return null;
        }
        try {
            FormControlRecord record = getControlStore().findByMessage(msg);
            if (record == null) {
                record = adHocRecord(msg);
            }
            if (record == null) {
                return null;
            }
            ResponseFingerprint fp =
                    new ResponseComparator(getCaptchaConfig().compiledStripPatterns())
                            .fingerprint(msg);
            int baselineHistoryId =
                    msg.getHistoryRef() != null ? msg.getHistoryRef().getHistoryId() : 0;
            record.recordBaseline(
                    fp,
                    FormControlRecord.BaselineSource.MANUAL,
                    System.currentTimeMillis(),
                    baselineHistoryId);
            record.setRequestTemplate(msg.cloneRequest());
            if (RequestMutator.isJsonBody(msg)) {
                record.setBodyType(FormControlRecord.BodyType.JSON);
            } else if (RequestMutator.isMultipartBody(msg)) {
                record.setBodyType(FormControlRecord.BodyType.MULTIPART);
            } else if (RequestMutator.isFormBody(msg)) {
                record.setBodyType(FormControlRecord.BodyType.FORM);
            } else {
                record.setBodyType(FormControlRecord.BodyType.OTHER);
            }
            LinkedHashMap<String, String> fields = new LinkedHashMap<>();
            for (String name : RequestMutator.fieldNames(msg)) {
                fields.put(name, RequestMutator.getFieldValue(msg, name));
            }
            if (!fields.isEmpty()) {
                record.setFields(fields);
            }
            int historyId =
                    msg.getHistoryRef() == null ? 0 : msg.getHistoryRef().getHistoryId();
            if (historyId > 0) {
                record.setSourceHistoryId(historyId);
            }
            String value = tokenValueOf(msg, record);
            if (value != null && !value.isEmpty()) {
                LinkedHashMap<String, String> familyValues = new LinkedHashMap<>();
                if (record.getTokenField() != null) {
                    VendorDefinition vendor = getCatalog().byId(record.getVendorId()).orElse(null);
                    for (String name : RequestMutator.fieldNames(msg)) {
                        if (name.equals(record.getTokenField())
                                || (vendor != null && vendor.matchesTokenField(leafOf(name)))) {
                            String v = RequestMutator.getFieldValue(msg, name);
                            if (v != null && !v.isEmpty()) {
                                familyValues.put(name, v);
                            }
                        }
                    }
                    if (!familyValues.containsKey(record.getTokenField())) {
                        familyValues.put(record.getTokenField(), value);
                    }
                }
                getTokenStore().capture(record.getKey(), value, familyValues, historyId);
            }
            getControlStore().upsert(record);
            getControlStore().refresh();
            CrimsonCaptchaPanel p = panel;
            if (p != null) {
                p.recordBaselineSet(record.getKey());
            }
            return record.getKey();
        } catch (Exception e) {
            LOGGER.warn("Could not set Crimson Captcha happy baseline", e);
            return null;
        }
    }

    // --- accessors -------------------------------------------------------------

    public synchronized CaptchaConfig getCaptchaConfig() {
        if (captchaConfig == null) {
            captchaConfig = new CaptchaConfig();
        }
        return captchaConfig;
    }

    public synchronized DetectionCatalog getCatalog() {
        if (catalog == null) {
            reloadDetectionCatalog();
        }
        return catalog;
    }

    /** Reloads the detection catalog (bundled table plus user overrides). */
    public synchronized void reloadDetectionCatalog() {
        catalog = DetectionCatalog.loadWithOverrides(getCaptchaConfig().userDetectionsFile());
        fingerprinter = new ControlFingerprinter(catalog);
        if (testingService != null) {
            testingService.setCatalog(catalog);
        }
        for (String warning : catalog.getWarnings()) {
            LOGGER.warn("Detection catalog: {}", warning);
        }
    }

    public synchronized ControlFingerprinter getFingerprinter() {
        if (fingerprinter == null) {
            getCatalog();
        }
        return fingerprinter;
    }

    public synchronized ControlStore getControlStore() {
        if (controlStore == null) {
            controlStore = new ControlStore();
        }
        return controlStore;
    }

    public synchronized TokenStore getTokenStore() {
        if (tokenStore == null) {
            tokenStore = new TokenStore(getCaptchaConfig().getMaxTokensPerForm());
        }
        return tokenStore;
    }

    public synchronized CaptchaAlertHelper getAlertHelper() {
        if (alertHelper == null) {
            alertHelper = new CaptchaAlertHelper();
        }
        return alertHelper;
    }

    /** Exports the full portable run bundle (catalogue, templates, tokens, outcomes) as JSON. */
    public String exportStateJson() {
        return SessionStateStore.toJson(
                getControlStore().all(),
                getTokenStore(),
                testingService == null ? Map.of() : testingService.snapshotResults());
    }

    /**
     * Imports a portable run bundle JSON, replacing the current catalogue, tokens and results.
     *
     * @return number of imported records, or -1 when the bundle could not be parsed
     */
    public int importStateJson(String json) {
        SessionStateStore.Snapshot snapshot;
        try {
            snapshot = SessionStateStore.parse(json);
        } catch (RuntimeException e) {
            return -1;
        }
        loadingState = true;
        try {
            if (testingService != null) {
                testingService.cancel();
                testingService.clearResults();
            }
            pendingResponses.clear();
            getTokenStore().clear();
            getAlertHelper().clearDedup();
            getControlStore().clear();
            for (FormControlRecord record : snapshot.records) {
                getControlStore().upsert(record);
            }
            for (CapturedToken token : snapshot.tokens) {
                getTokenStore().restore(token);
            }
            if (panel != null) {
                panel.restoreResults(snapshot.results);
            } else {
                getTestingService().restoreResults(snapshot.results);
            }
        } finally {
            loadingState = false;
        }
        getControlStore().refresh();
        saveSessionStateSoon();
        return snapshot.records.size();
    }

    /** ZAP-native options parameter bridging global ZAP config to CaptchaConfig. */
    public CaptchaOptionsParam getOptionsParam() {
        return optionsParam;
    }

    /** Copies current settings into the ZAP global config (called after the options panel saves). */
    public void syncNativeOptions() {
        CaptchaOptionsParam param = optionsParam;
        if (param != null) {
            param.syncFromConfig();
        }
    }

    /** Shared headless testing service used by the panel, API and future automation jobs. */
    public synchronized TestingService getTestingService() {
        if (testingService == null) {
            HttpSender sender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
            testingService =
                    new TestingService(
                            getCaptchaConfig(),
                            getCatalog(),
                            getTokenStore(),
                            m -> {
                                m.setUserObject(REPLAY_MARKER);
                                sender.sendAndReceive(m);
                            },
                            (finding, record, outcome) ->
                                    getAlertHelper().raiseFinding(finding, record, outcome));
        }
        return testingService;
    }

    public synchronized CrimsonCaptchaPanel getPanel() {
        if (panel == null) {
            panel = new CrimsonCaptchaPanel(this);
        }
        return panel;
    }

    public synchronized OptionsCaptchaPanel getOptionsPanel() {
        if (optionsPanel == null) {
            optionsPanel = new OptionsCaptchaPanel(this);
        }
        return optionsPanel;
    }

    /** Shows and selects the work panel. */
    public void showPanel() {
        if (hasView()) {
            getPanel().setTabFocus();
        }
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        try {
            release();
        } finally {
            // Close the events last. Do this also when an earlier step fails.
            CaptchaTestEngine.closeEvents();
        }
    }

    /** Stops the work of the add-on and frees its resources. */
    private void release() {
        ZAP.getEventBus()
                .unregisterConsumer(
                        alertConsumer, AlertEventPublisher.getPublisher().getPublisherName());
        saveSessionStateNow();
        stateSaveTimer.cancel();
        TestingService service = testingService;
        if (service != null) {
            service.shutdown();
        }
        testingService = null;
        super.unload();
        CrimsonCaptchaPanel p = panel;
        if (p != null) {
            p.cleanup();
        }
        pendingResponses.clear();
        panel = null;
        optionsPanel = null;
        controlStore = null;
        tokenStore = null;
        alertHelper = null;
        catalog = null;
        fingerprinter = null;
    }

    @Override
    public String getAuthor() {
        return "Renico Koen / crimsonwall.com";
    }

    @Override
    public String getDescription() {
        return getMessages().getString("crimsoncaptcha.desc");
    }

    @Override
    public URL getURL() {
        try {
            return URI.create("https://github.com/crimsonwall/crimsoncaptcha").toURL();
        } catch (Exception e) {
            return null;
        }
    }

    /** Returns the scaled add-on icon, loading it once and caching it. */
    public static synchronized ImageIcon getIcon() {
        if (cachedIcon == null) {
            cachedIcon =
                    new ImageIcon(
                            DisplayUtils.getScaledIcon(
                                            ExtensionCrimsonCaptcha.class.getResource(
                                                    "crimsoncaptcha-icon.png"))
                                    .getImage());
        }
        return cachedIcon;
    }
}
