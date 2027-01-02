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
package com.crimsonwall.crimsoncaptcha.test;

import com.crimsonwall.crimsoncaptcha.CoverageEvents;
import com.crimsonwall.crimsoncaptcha.alert.FindingType;
import com.crimsonwall.crimsoncaptcha.catalog.TriageStatus;
import com.crimsonwall.crimsoncaptcha.catalog.ControlStore;
import com.crimsonwall.crimsoncaptcha.catalog.DetectionCatalog;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.catalog.TokenShape;
import com.crimsonwall.crimsoncaptcha.catalog.VendorDefinition;
import com.crimsonwall.crimsoncaptcha.config.CaptchaConfig;
import com.crimsonwall.crimsoncaptcha.detect.FormParser;
import com.crimsonwall.crimsoncaptcha.detect.FormParser.ParsedForm;
import com.crimsonwall.crimsoncaptcha.test.ResponseComparator.Verdict;
import com.crimsonwall.crimsoncaptcha.token.CapturedToken;
import com.crimsonwall.crimsoncaptcha.token.TokenStore;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import java.util.regex.Pattern;
import org.apache.commons.httpclient.URI;
import org.json.JSONObject;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;

/**
 * The active test engine: replays a catalogued guarded action with absent, empty, garbage,
 * replayed, cross-context and stale tokens, probes branch completeness under an absent token,
 * re-sends the action on an alternate verb, and checks honeypot/time-trap correctness.
 *
 * <p>Every probe is bounded by the configured per-action request cap, and no code path solves
 * or evades a challenge — the engine only varies server-visible token state to verify
 * enforcement. Mutations fail closed: when a token carrier cannot be removed or set, the probe is
 * recorded as skipped instead of being sent unmodified.
 */
public final class CaptchaTestEngine {

    /** Abstraction over ZAP's send paths: manual replay (HttpSender) or active-scan rule. */
    public interface RequestSender {
        void send(HttpMessage msg) throws Exception;
    }

    /**
     * Sets Content-Length from the body. A probe changes the body, and ZAP does not update the
     * header. A wrong value makes the server wait for bytes that never come.
     */
    static void fixContentLength(HttpMessage msg) {
        boolean declared = msg.getRequestHeader().getHeader(HttpHeader.CONTENT_LENGTH) != null;
        if (declared || msg.getRequestBody().length() > 0) {
            msg.getRequestHeader().setContentLength(msg.getRequestBody().length());
        }
    }

    /** Receives probe outcomes as they are produced (for live UI updates). */
    public interface OutcomeListener {
        void onOutcome(TestOutcome outcome);

        default void onOutcomeReplaced(TestOutcome oldOutcome, TestOutcome newOutcome) {
            onOutcome(newOutcome);
        }
    }

    /** Fingerprint + outcome of one sent probe. */
    private static final class ProbeResult {
        final ResponseFingerprint fingerprint;
        final TestOutcome outcome;
        final boolean rateLimited;
        final boolean authLoss;

        ProbeResult(
                ResponseFingerprint fingerprint,
                TestOutcome outcome,
                boolean rateLimited,
                boolean authLoss) {
            this.authLoss = authLoss;
            this.fingerprint = fingerprint;
            this.outcome = outcome;
            this.rateLimited = rateLimited;
        }
    }

    private static final String DOUBLE_USE_SECOND =
            "captured token replay 2 of 2 (double-use accepted)";

    private static final String NO_BASELINE_NOTE =
            "No happy-path baseline captured; possible bypass observed but not confirmed as a "
                    + "finding. Submit the form successfully through ZAP (or set a happy baseline) "
                    + "and re-test.";

    /** True for the name of an anti-CSRF field. */
    public static boolean isCsrfField(String name) {
        return CSRF_FIELD_NAME.matcher(name).find();
    }

    /** True for the name of a request header that carries an anti-CSRF value. */
    public static boolean isCsrfHeader(String name) {
        return CSRF_HEADER_NAME.matcher(name).find();
    }

    private static final Pattern CSRF_HEADER_NAME =
            Pattern.compile("(?i)(csrf|xsrf|anti[_-]?forgery|requestverificationtoken)");

    // A 403 reply with one of these words is a reply of the control, not of a firewall.
    private static final Pattern NAMES_CONTROL =
            Pattern.compile("(?i)(captcha|challenge|turnstile|robot|human|verification)");

    /** Field names whose values are anti-CSRF (not anti-automation) and must be refreshed, not probed. */
    private static final Pattern CSRF_FIELD_NAME =
            Pattern.compile(
                    "(?i)(csrf[_-]?(?:token|key)|authenticity[_-]?token|_token|_xsrf"
                            + "|anti[_-]?forgery|requestverificationtoken)");

    /** Other one-time values refreshed from the form page before probing (timers, nonces). */
    private static final Pattern ONE_TIME_FIELD_NAME =
            Pattern.compile(
                    "(?i)(csrf[_-]?(?:token|key)|authenticity[_-]?token|_token|_xsrf"
                            + "|anti[_-]?forgery|requestverificationtoken"
                            + "|(^|_)(nonce|timestamp|time|timer|stamp|elapsed|duration|build)(_|$))");

    private final CaptchaConfig config;
    private final DetectionCatalog catalog;
    private final TokenStore tokenStore;
    private final RequestSender sender;
    private final ResponseComparator comparator;
    private final BooleanSupplier cancelled;
    private final OutcomeListener outcomeListener;

    /** Timestamp of the last probe send, for inter-probe pacing. */
    private long lastSendNanos;

    /** Action URL of the record under test (for per-send mode checks). */
    private String currentActionUrl = "";

    /** Set once a probe is rate-limited; remaining probes are skipped when stop-on-throttle is on. */
    private boolean runThrottled;

    /** Optional shared run/host budget and cooldown breaker. */
    private RunBudget budget;

    private String currentHost = "";

    /** Extra check for a URL other than the action URL. Returns a block reason or null. */
    private Function<String, String> urlGate = url -> null;

    /** Tests of this run that got a reply which is not throttled and not an auth loss. */
    private final Set<TestType> answered = new java.util.HashSet<>();

    /** Tests of this run with a reply that cannot show that a gap is gone. */
    private final Set<TestType> noProof = new java.util.HashSet<>();

    /** Response of the absent-token probe. The branch test compares against it. */
    private HttpMessage absentResponse;

    /** Path of the page that holds the form. */
    private String currentFormPath = "";

    /** Warning that applies to every probe of this run. */
    private String runWarning = "";

    /** True when a refreshed one-time field can also cause a rejection. */
    private boolean oneTimeFieldPresent;

    /** True while a probe replays a used single-use token. A rejection then proves nothing. */
    private boolean replaysUsedToken;

    /** True when the happy baseline is a manual one that looks like an error. */
    private boolean suspectBaseline;

    public CaptchaTestEngine(
            CaptchaConfig config,
            DetectionCatalog catalog,
            TokenStore tokenStore,
            RequestSender sender,
            ResponseComparator comparator) {
        this(config, catalog, tokenStore, sender, comparator, () -> false, null);
    }

    public CaptchaTestEngine(
            CaptchaConfig config,
            DetectionCatalog catalog,
            TokenStore tokenStore,
            RequestSender sender,
            ResponseComparator comparator,
            BooleanSupplier cancelled) {
        this(config, catalog, tokenStore, sender, comparator, cancelled, null);
    }

    public CaptchaTestEngine(
            CaptchaConfig config,
            DetectionCatalog catalog,
            TokenStore tokenStore,
            RequestSender sender,
            ResponseComparator comparator,
            BooleanSupplier cancelled,
            OutcomeListener outcomeListener) {
        this.config = config;
        this.catalog = catalog;
        this.tokenStore = tokenStore;
        this.sender = sender;
        this.comparator = comparator;
        this.cancelled = cancelled == null ? () -> false : cancelled;
        this.outcomeListener = outcomeListener;
    }

    /** Attaches a shared run/host budget (optional; used by the testing service). */
    public void setRunBudget(RunBudget budget) {
        this.budget = budget;
    }

    /** Sets the run-policy check for URLs that the engine fetches besides the action URL. */
    public void setUrlGate(Function<String, String> gate) {
        this.urlGate = gate == null ? url -> null : gate;
    }

    /**
     * Runs the selected probes against one catalogued form.
     *
     * @param record the catalog entry under test
     * @param selected probes to run (the absent-token baseline runs first when enabled)
     */
    public TestRunResult run(FormControlRecord record, EnumSet<TestType> selected) {
        TestRunResult result = runTests(record, selected);
        // Tell other add-ons that this control was tested.
        if (!result.getOutcomes().isEmpty()) {
            publishTested(record);
        }
        return result;
    }

    // Guards eventsClosed. A run cannot publish while the unload closes the events.
    private static final Object EVENT_LOCK = new Object();

    // True after the unload. A run that still ends must not register the publisher again.
    private static boolean eventsClosed;

    /** Permits events again. Call this when the add-on loads. */
    public static void openEvents() {
        synchronized (EVENT_LOCK) {
            eventsClosed = false;
        }
    }

    /** Stops all later events and removes the publisher. Call this when the add-on unloads. */
    public static void closeEvents() {
        synchronized (EVENT_LOCK) {
            eventsClosed = true;
            CoverageEvents.close();
        }
    }

    private static void publishTested(FormControlRecord record) {
        synchronized (EVENT_LOCK) {
            if (!eventsClosed) {
                CoverageEvents.publish(
                        "WSTG-BUSL-07", record.getMethod(), record.getActionUrl(), "", true);
            }
        }
    }

    private TestRunResult runTests(FormControlRecord record, EnumSet<TestType> selected) {
        TestRunResult result = new TestRunResult(record.getKey());
        runThrottled = false;
        absentResponse = null;
        answered.clear();
        noProof.clear();
        runWarning = "";
        oneTimeFieldPresent = false;
        replaysUsedToken = false;
        suspectBaseline = false;
        currentFormPath = pathOf(record.getSourcePageUrl());
        currentActionUrl = record.getActionUrl();
        currentHost = ControlStore.hostOf(record.getActionUrl());
        if (currentHost == null) {
            currentHost = "";
        }

        String modeBlock = ModeGuard.blockReason(record.getActionUrl());
        if (modeBlock != null) {
            skip(result, TestType.TOKEN_ABSENT, modeBlock);
            finish(record, result);
            return result;
        }

        if (record.isReportOnly()) {
            skip(result, TestType.TOKEN_ABSENT, "report-only control");
            finish(record, result);
            return result;
        }
        if (record.getBodyType() == FormControlRecord.BodyType.OTHER) {
            skip(
                    result,
                    TestType.TOKEN_ABSENT,
                    "unsupported request body type: " + record.getBodyType());
            finish(record, result);
            return result;
        }

        if (record.isNeedsCapture()) {
            skip(
                    result,
                    TestType.TOKEN_ABSENT,
                    "credentials were not saved; submit the form again through ZAP");
            finish(record, result);
            return result;
        }

        HttpMessage template = templateFor(record);
        if (template == null) {
            skip(result, TestType.TOKEN_ABSENT, "no usable request template");
            finish(record, result);
            return result;
        }

        ResponseFingerprint happy = record.getHappyFingerprint();
        // Ignore a degenerate baseline (challenge/error page captured by mistake) so it can never
        // turn a blocked response into a confirmed High finding.
        // A manual baseline is the choice of the tester. Keep it and show a warning.
        if (happy != null
                && (happy.hasChallengeMarkers()
                        || happy.getStatusClass() < 2
                        || happy.getStatusClass() > 3)) {
            if (record.getBaselineSource() == FormControlRecord.BaselineSource.MANUAL) {
                runWarning = "Warning: the manual happy baseline looks like a challenge or error page.";
                suspectBaseline = happy.getStatusClass() < 2 || happy.getStatusClass() > 3;
            } else {
                happy = null;
            }
        }
        String tokenField = record.getTokenField();
        String tokenHeader = record.getTokenHeader();
        String tokenCookie = record.getTokenCookie();
        boolean tokenCarrier = tokenField != null || tokenHeader != null || tokenCookie != null;

        // Anti-CSRF tokens age faster than challenge tokens; refresh them from the form page so
        // probes are not rejected by the CSRF layer (a false "blocked" baseline).
        refreshOneTimeFields(result, template, record, tokenField);

        // --- Baseline: token absent (also the client-only enforcement test). ---
        ResponseFingerprint blocked = null;
        if (tokenCarrier) {
            if (!config.isTestAbsent()) {
                skip(result, TestType.TOKEN_ABSENT, "test disabled in options");
            } else {
                ProbeResult absent =
                        absentProbe(
                                result, template, record, tokenField, tokenHeader, tokenCookie, happy);
                if (absent != null && !absent.rateLimited) {
                    // A response that only differs is not proof of a block.
                    blocked =
                            absent.outcome.getVerdict() == Verdict.MATCHES_BLOCKED
                                    ? absent.fingerprint
                                    : null;
                    if (absent.outcome.getFinding() == FindingType.CLIENT_ONLY_ENFORCEMENT) {
                        // The control is not enforced at all; further token tests add nothing.
                        finish(record, result);
                        return result;
                    }
                }
                if (absent != null && absent.rateLimited && config.isStopOnRateLimit()) {
                    finish(record, result);
                    return result;
                }
            }
        }

        // --- Token verification depth tests. ---
        if (tokenCarrier) {
            tokenProbe(selected, result, template, record, tokenField, tokenHeader, tokenCookie,
                    TestType.TOKEN_EMPTY, null, happy, blocked, FindingType.VERIFICATION_GAP);
            tokenProbe(selected, result, template, record, tokenField, tokenHeader, tokenCookie,
                    TestType.TOKEN_GARBAGE, null, happy, blocked, FindingType.VERIFICATION_GAP);
            if (selected.contains(TestType.TOKEN_REPLAY)) {
                CapturedToken used = tokenStore.latest(record.getKey());
                tokenProbe(selected, result, template, record, tokenField, tokenHeader, tokenCookie,
                        TestType.TOKEN_REPLAY, used, happy, blocked,
                        FindingType.TOKEN_REUSE_ACCEPTED);
            }
            if (selected.contains(TestType.TOKEN_CROSS_CONTEXT)) {
                CapturedToken other =
                        tokenStore.latestFromOtherForm(record.getKey(), currentHost);
                tokenProbe(selected, result, template, record, tokenField, tokenHeader, tokenCookie,
                        TestType.TOKEN_CROSS_CONTEXT, other, happy, blocked,
                        FindingType.CONTEXT_BINDING_GAP);
            }
            if (selected.contains(TestType.TOKEN_STALE)) {
                CapturedToken stale =
                        tokenStore.olderThan(
                                record.getKey(), config.getStaleThresholdSeconds() * 1000L);
                tokenProbe(selected, result, template, record, tokenField, tokenHeader, tokenCookie,
                        TestType.TOKEN_STALE, stale, happy, blocked,
                        FindingType.STALE_TOKEN_ACCEPTED);
            }
            if (selected.contains(TestType.TOKEN_CROSS_SESSION)) {
                CapturedToken previous = tokenStore.latestFromPreviousSession(record.getKey());
                tokenProbe(selected, result, template, record, tokenField, tokenHeader, tokenCookie,
                        TestType.TOKEN_CROSS_SESSION, previous, happy, blocked,
                        FindingType.CROSS_SESSION_TOKEN_ACCEPTED);
            }
        }

        // --- Double-use confirmation: replay the captured token twice in a row. ---
        if (tokenCarrier
                && selected.contains(TestType.TOKEN_DOUBLE_USE)
                && config.isTestDoubleUse()) {
            doubleUseProbe(
                    result, template, record, tokenField, tokenHeader, tokenCookie, happy, blocked);
        }

        // --- Token family integrity: corrupt one member while replaying the rest. ---
        if (tokenCarrier
                && selected.contains(TestType.TOKEN_FAMILY_CORRUPT)
                && config.isTestFamilyCorrupt()) {
            replaysUsedToken = tokenCarrier && !isMultiUseVendorToken(record);
            familyCorruptionProbe(
                    result, template, record, tokenField, tokenHeader, tokenCookie, happy, blocked);
            replaysUsedToken = false;
        }

        // --- Branch completeness: does an absent-token branch differ by input class? ---
        if (selected.contains(TestType.BRANCH_KNOWN) && config.isTestBranch()) {
            branchProbe(result, template, record, tokenField, tokenHeader, tokenCookie, happy, blocked);
        }

        // --- Verb coverage: is the action guarded on an alternate verb too? ---
        if (selected.contains(TestType.VERB_ALTERNATE) && config.isTestVerb()) {
            verbProbe(result, template, record, tokenField, tokenHeader, tokenCookie, happy, blocked);
        }

        // --- Honeypot correctness: filling the honeypot must block the submission. ---
        if (selected.contains(TestType.HONEYPOT_FILLED) && config.isTestHoneypot()) {
            replaysUsedToken = tokenCarrier && !isMultiUseVendorToken(record);
            honeypotProbe(result, template, record, tokenField, tokenHeader, tokenCookie, happy, blocked);
            replaysUsedToken = false;
        }

        // --- Time-trap correctness: an expired/zeroed trap must block the submission. ---
        if (selected.contains(TestType.TIME_TRAP) && config.isTestHoneypot()) {
            replaysUsedToken = tokenCarrier && !isMultiUseVendorToken(record);
            timeTrapProbe(result, template, record, tokenField, tokenHeader, tokenCookie, happy, blocked);
            replaysUsedToken = false;
        }

        finish(record, result);
        return result;
    }

    private void finish(FormControlRecord record, TestRunResult result) {
        // Keep an earlier finding when this run did not test it again with a clear answer.
        for (String earlier : record.getFindings()) {
            // FIXED from the tester removes a finding that a new reply did not confirm.
            boolean cleared =
                    record.getTriageStatus() == TriageStatus.FIXED && testedAgain(earlier);
            if (!cleared && !isResolved(earlier, result)) {
                result.retain(earlier);
            }
        }
        // A confirmed finding shows that the gap is not fixed.
        if (record.getTriageStatus() == TriageStatus.FIXED && !result.getFindings().isEmpty()) {
            record.setTriageStatus(TriageStatus.OPEN);
        }
        record.setPreviousLastTestSummary(record.getLastTestSummary());
        record.setPreviousFindings(record.getFindings());
        record.setLastTested(System.currentTimeMillis());
        record.setLastTestSummary(result.summary());
        java.util.Set<String> names = new LinkedHashSet<>();
        for (FindingType f : result.getFindings()) {
            names.add(f.name());
        }
        names.addAll(result.getRetainedFindings());
        record.setFindings(names);
    }

    // True when this run got a usable reply for a test of this finding.
    private boolean testedAgain(String name) {
        FindingType type;
        try {
            type = FindingType.valueOf(name);
        } catch (IllegalArgumentException e) {
            return false;
        }
        switch (type) {
            case CLIENT_ONLY_ENFORCEMENT:
                return answered.contains(TestType.TOKEN_ABSENT);
            case VERIFICATION_GAP:
                return answered.contains(TestType.TOKEN_GARBAGE)
                        && (!config.isTestEmpty() || answered.contains(TestType.TOKEN_EMPTY));
            case TOKEN_REUSE_ACCEPTED:
                return answered.contains(TestType.TOKEN_REPLAY);
            case CONTEXT_BINDING_GAP:
                return answered.contains(TestType.TOKEN_CROSS_CONTEXT);
            case STALE_TOKEN_ACCEPTED:
                return answered.contains(TestType.TOKEN_STALE);
            case BRANCH_GAP:
                return answered.contains(TestType.BRANCH_RANDOM);
            case DECORATIVE_HONEYPOT:
                return answered.contains(TestType.HONEYPOT_FILLED);
            case VERB_GUARD_GAP:
                return answered.contains(TestType.VERB_ALTERNATE);
            case TOKEN_FAMILY_GAP:
                return answered.contains(TestType.TOKEN_FAMILY_CORRUPT);
            case CROSS_SESSION_TOKEN_ACCEPTED:
                return answered.contains(TestType.TOKEN_CROSS_SESSION);
            case DECORATIVE_TIME_TRAP:
                return answered.contains(TestType.TIME_TRAP);
            default:
                return false;
        }
    }

    // Double use is clear only after the second replay, or when the first one is rejected.
    private boolean doubleUseAnswered(TestRunResult result) {
        if (noProof.contains(TestType.TOKEN_DOUBLE_USE)) {
            return false;
        }
        for (TestOutcome o : result.getOutcomes()) {
            if (o.getTestType() != TestType.TOKEN_DOUBLE_USE || o.isSkipped()) {
                continue;
            }
            if (o.getVerdict() == Verdict.MATCHES_BLOCKED
                    || (DOUBLE_USE_SECOND.equals(o.getLabel())
                            && o.getVerdict() == Verdict.MATCHES_HAPPY)) {
                return true;
            }
        }
        return false;
    }

    // True when the run gave a clear answer for every test that can raise the finding.
    private boolean isResolved(String name, TestRunResult result) {
        FindingType type;
        try {
            type = FindingType.valueOf(name);
        } catch (IllegalArgumentException e) {
            return false;
        }
        switch (type) {
            case CLIENT_ONLY_ENFORCEMENT:
                return conclusive(result, TestType.TOKEN_ABSENT);
            case VERIFICATION_GAP:
                return conclusive(result, TestType.TOKEN_GARBAGE)
                        && (!config.isTestEmpty() || conclusive(result, TestType.TOKEN_EMPTY));
            case TOKEN_REUSE_ACCEPTED:
                return conclusive(result, TestType.TOKEN_REPLAY)
                        || doubleUseAnswered(result);
            case CONTEXT_BINDING_GAP:
                return conclusive(result, TestType.TOKEN_CROSS_CONTEXT);
            case STALE_TOKEN_ACCEPTED:
                return conclusive(result, TestType.TOKEN_STALE);
            case BRANCH_GAP:
                return conclusive(result, TestType.BRANCH_RANDOM);
            case DECORATIVE_HONEYPOT:
                return conclusive(result, TestType.HONEYPOT_FILLED);
            case VERB_GUARD_GAP:
                return conclusive(result, TestType.VERB_ALTERNATE);
            case TOKEN_FAMILY_GAP:
                return conclusive(result, TestType.TOKEN_FAMILY_CORRUPT);
            case CROSS_SESSION_TOKEN_ACCEPTED:
                return conclusive(result, TestType.TOKEN_CROSS_SESSION);
            case DECORATIVE_TIME_TRAP:
                return conclusive(result, TestType.TIME_TRAP);
            default:
                return false;
        }
    }

    private boolean conclusive(TestRunResult result, TestType type) {
        if (noProof.contains(type)) {
            return false;
        }
        for (TestOutcome o : result.getOutcomes()) {
            if (o.getTestType() != type || o.isSkipped() || o.getVerdict() == null) {
                continue;
            }
            if (o.getVerdict() == Verdict.MATCHES_HAPPY
                    || o.getVerdict() == Verdict.MATCHES_BLOCKED
                    // The two branch probes are compared with each other, not with a baseline.
                    || (type == TestType.BRANCH_RANDOM
                            && o.getVerdict() != Verdict.INCONCLUSIVE)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Re-fetches the form page (GET, preserving the captured headers/cookies) and substitutes
     * fresh anti-CSRF/time-trap values into the template, so probes test the challenge layer
     * rather than tripping the CSRF layer. The fetch counts against the volume cap. Any failure
     * degrades to the copied (possibly stale) values.
     */
    private void refreshOneTimeFields(
            TestRunResult result, HttpMessage template, FormControlRecord record, String tokenField) {
        Set<String> oneTimeFields = new LinkedHashSet<>();
        Set<String> honeypots = new LinkedHashSet<>(record.getHoneypotFields());
        for (String name : RequestMutator.fieldNames(template)) {
            if (name.equals(tokenField) || honeypots.contains(name)) {
                continue;
            }
            if (ONE_TIME_FIELD_NAME.matcher(name).find()
                    || record.getTimeTrapFields().contains(name)) {
                oneTimeFields.add(name);
            }
        }
        if (oneTimeFields.isEmpty() || volumeCapped(result) || cancelled.getAsBoolean()) {
            return;
        }
        if (runThrottled || ModeGuard.blockReason(currentActionUrl) != null) {
            return;
        }
        oneTimeFieldPresent = true;
        String refreshUrl =
                record.getSourcePageUrl() != null && !record.getSourcePageUrl().isEmpty()
                        ? record.getSourcePageUrl()
                        : record.getActionUrl();
        // The fetch carries the cookies and Authorization of the submission.
        // Never send them to another scheme, host or port.
        if (!sameOrigin(refreshUrl, record.getActionUrl())
                || !sameOrigin(refreshUrl, template.getRequestHeader().getURI().toString())) {
            return;
        }
        if (ModeGuard.blockReason(refreshUrl) != null || urlGate.apply(refreshUrl) != null) {
            return;
        }
        HttpMessage fetch;
        try {
            fetch = template.cloneAll();
            fetch.getRequestHeader().setMethod("GET");
            fetch.getRequestHeader().setURI(new URI(refreshUrl, true));
            fetch.getRequestHeader().setHeader("Content-Length", null);
            fetch.getRequestHeader().setHeader("Content-Type", null);
            fetch.getRequestBody().setBody("");
        } catch (Exception e) {
            return;
        }
        try {
            pace();
            if (cancelled.getAsBoolean() || Thread.currentThread().isInterrupted()) {
                return;
            }
            if (budget != null && !budget.tryAcquire(currentHost)) {
                return;
            }
            fixContentLength(fetch);
            sender.send(fetch);
            lastSendNanos = System.nanoTime();
        } catch (Exception e) {
            return;
        }
        result.incrementRequests();
        if (isRateLimited(fetch)) {
            if (budget != null) {
                budget.onRateLimited(currentHost);
            }
            if (config.isStopOnRateLimit()) {
                runThrottled = true;
            }
            return;
        }
        if (fetch.getResponseHeader() == null || fetch.getResponseHeader().isEmpty()) {
            return;
        }
        String body = fetch.getResponseBody() == null ? "" : fetch.getResponseBody().toString();
        for (ParsedForm form : FormParser.parse(body, refreshUrl)) {
            for (Map.Entry<String, String> field : form.fields.entrySet()) {
                String name = field.getKey();
                if (!oneTimeFields.contains(name)
                        || name.equals(tokenField)
                        || honeypots.contains(name)) {
                    continue;
                }
                if (field.getValue() != null
                        && !field.getValue().isEmpty()
                        && RequestMutator.getFieldValue(template, name) != null) {
                    RequestMutator.setFieldValue(template, name, field.getValue());
                }
            }
        }
    }

    static boolean sameOrigin(String first, String second) {
        try {
            java.net.URL a = java.net.URI.create(first).toURL();
            java.net.URL b = java.net.URI.create(second).toURL();
            int portA = a.getPort() < 0 ? a.getDefaultPort() : a.getPort();
            int portB = b.getPort() < 0 ? b.getDefaultPort() : b.getPort();
            return !a.getHost().isEmpty()
                    && a.getProtocol().equalsIgnoreCase(b.getProtocol())
                    && a.getHost().equalsIgnoreCase(b.getHost())
                    && portA == portB;
        } catch (Exception e) {
            // An address that cannot be read is not the same origin.
            return false;
        }
    }

    private static String pathOf(String url) {
        if (url == null || url.isEmpty()) {
            return "";
        }
        try {
            String path = java.net.URI.create(url).getRawPath();
            if (path == null || path.isEmpty()) {
                return "/";
            }
            return path.length() > 1 && path.endsWith("/")
                    ? path.substring(0, path.length() - 1)
                    : path;
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    // A redirect back to the form looks the same after success and after failure.
    private boolean isRedirectBackToForm(ResponseFingerprint fp) {
        if (fp.getStatusClass() != 3) {
            return false;
        }
        if (fp.getRedirect() == ResponseFingerprint.RedirectClass.SAME_PATH) {
            return true;
        }
        String target = fp.getRedirectTarget();
        int query = target.indexOf('?');
        String path = query < 0 ? target : target.substring(0, query);
        return !currentFormPath.isEmpty() && path.equalsIgnoreCase(currentFormPath);
    }

    /** Honours the configured inter-probe delay so runs stay quiet against rate limiters. */
    private void pace() {
        long paceMs = config.getPaceMillis();
        if (paceMs <= 0) {
            return;
        }
        long sinceMs = (System.nanoTime() - lastSendNanos) / 1_000_000L;
        if (sinceMs < paceMs) {
            try {
                Thread.sleep(paceMs - sinceMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    // --- template ------------------------------------------------------------

    private HttpMessage templateFor(FormControlRecord record) {
        HttpMessage captured = record.getRequestTemplate();
        if (captured != null) {
            return captured.cloneAll();
        }
        if (record.getActionUrl() == null || record.getFields().isEmpty()) {
            return null;
        }
        if (record.getBodyType() == FormControlRecord.BodyType.MULTIPART
                || record.getBodyType() == FormControlRecord.BodyType.OTHER) {
            return null;
        }
        try {
            URI uri = new URI(record.getActionUrl(), true);
            HttpRequestHeader header =
                    new HttpRequestHeader(record.getMethod(), uri, HttpHeader.HTTP11);
            HttpMessage msg = new HttpMessage(header);
            msg.getRequestHeader().setHeader("User-Agent", "CrimsonCaptcha/0.1 (ZAP add-on)");
            if ("GET".equalsIgnoreCase(record.getMethod())) {
                msg.getRequestHeader()
                        .getURI()
                        .setEscapedQuery(RequestMutator.encode(record.getFields()));
            } else if (record.getBodyType() == FormControlRecord.BodyType.JSON) {
                JSONObject json = new JSONObject();
                record.getFields().forEach(json::put);
                msg.getRequestBody().setBody(json.toString());
                msg.getRequestHeader().setHeader("Content-Type", "application/json");
            } else {
                msg.getRequestBody().setBody(RequestMutator.encode(record.getFields()));
                msg.getRequestHeader()
                        .setHeader("Content-Type", "application/x-www-form-urlencoded");
            }
            return msg;
        } catch (Exception e) {
            return null;
        }
    }

    // --- probes --------------------------------------------------------------

    /** Returns every body field that belongs to the token family of the record's vendor. */
    private List<String> tokenFieldsFor(FormControlRecord record, HttpMessage template) {
        Set<String> fields = new LinkedHashSet<>();
        String primary = record.getTokenField();
        if (primary != null) {
            fields.add(primary);
        }
        if (record.getVendorId() != null && !record.getVendorId().isEmpty()) {
            catalog.byId(record.getVendorId())
                    .ifPresent(
                            def -> {
                                List<Pattern> family =
                                        primary == null ? null : def.tokenFamilyFor(leafOf(primary));
                                for (String name : RequestMutator.fieldNames(template)) {
                                    String leaf = leafOf(name);
                                    if (family != null) {
                                        if (VendorDefinition.matchesFamily(family, leaf)) {
                                            fields.add(name);
                                        }
                                    } else if (def.matchesTokenField(leaf)) {
                                        fields.add(name);
                                    }
                                }
                            });
        }
        return new ArrayList<>(fields);
    }

    private static String leafOf(String name) {
        int dot = name.lastIndexOf('.');
        return dot >= 0 ? name.substring(dot + 1) : name;
    }

    /**
     * Removes the token from a probe. Returns {@code false} when the carrier could not be removed
     * (unsupported body, field missing) — callers must not send the probe in that case.
     */
    private boolean removeTokenFromProbe(
            HttpMessage probe,
            FormControlRecord record,
            HttpMessage template,
            String tokenField,
            String tokenHeader,
            String tokenCookie) {
        if (tokenField == null && tokenHeader == null && tokenCookie == null) {
            return false;
        }
        if (tokenField != null) {
            if (!RequestMutator.removeField(probe, tokenField)) {
                return false;
            }
            for (String field : tokenFieldsFor(record, template)) {
                if (!field.equals(tokenField)) {
                    RequestMutator.removeField(probe, field);
                }
            }
        }
        if (tokenHeader != null) {
            if (probe.getRequestHeader().getHeader(tokenHeader) != null
                    && !RequestMutator.removeToken(probe, null, tokenHeader)) {
                return false;
            }
        }
        if (tokenCookie != null) {
            // Removing an already-absent cookie is fine; removing a present one must succeed.
            if (RequestMutator.getCookie(probe, tokenCookie) != null
                    && !RequestMutator.removeCookie(probe, tokenCookie)) {
                return false;
            }
        }
        return true;
    }

    private ProbeResult absentProbe(
            TestRunResult result,
            HttpMessage template,
            FormControlRecord record,
            String tokenField,
            String tokenHeader,
            String tokenCookie,
            ResponseFingerprint happy) {
        HttpMessage probe = clone(template);
        if (probe == null) {
            skip(result, TestType.TOKEN_ABSENT, "clone failed");
            return null;
        }
        if (!removeTokenFromProbe(probe, record, template, tokenField, tokenHeader, tokenCookie)) {
            skip(
                    result,
                    TestType.TOKEN_ABSENT,
                    "could not remove token carrier (unsupported body or missing field)");
            return null;
        }
        return send(
                result,
                TestType.TOKEN_ABSENT,
                "token carrier removed ("
                        + carrierDescription(tokenField, tokenHeader, tokenCookie)
                        + ")",
                probe,
                happy,
                null,
                FindingType.CLIENT_ONLY_ENFORCEMENT,
                true);
    }

    private static String carrierDescription(
            String tokenField, String tokenHeader, String tokenCookie) {
        StringBuilder sb = new StringBuilder();
        if (tokenField != null) {
            sb.append("field '").append(tokenField).append("'");
        }
        if (tokenHeader != null) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append("header '").append(tokenHeader).append("'");
        }
        if (tokenCookie != null) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append("cookie '").append(tokenCookie).append("'");
        }
        return sb.toString();
    }

    private void tokenProbe(
            EnumSet<TestType> selected,
            TestRunResult result,
            HttpMessage template,
            FormControlRecord record,
            String tokenField,
            String tokenHeader,
            String tokenCookie,
            TestType type,
            CapturedToken captured,
            ResponseFingerprint happy,
            ResponseFingerprint blocked,
            FindingType onMatch) {
        if (!selected.contains(type) || !configEnabled(type)) {
            return;
        }
        if (volumeCapped(result)) {
            skip(result, type, "volume cap reached");
            result.markVolumeCapped();
            return;
        }
        if (config.isStopOnRateLimit() && runThrottled) {
            skip(result, type, "run stopped after rate-limit");
            return;
        }
        if (isMultiUseVendorToken(record)
                && (type == TestType.TOKEN_REPLAY
                        || type == TestType.TOKEN_STALE
                        || type == TestType.TOKEN_CROSS_CONTEXT
                        || type == TestType.TOKEN_CROSS_SESSION)) {
            skip(
                    result,
                    type,
                    "vendor token is a multi-use session credential; replay/stale/cross-context "
                            + "not meaningful");
            return;
        }
        if (type == TestType.TOKEN_REPLAY
                && captured != null
                && "turnstile".equals(record.getVendorId())
                && captured.ageMs() < 5_000L) {
            skip(
                    result,
                    type,
                    "captured token is younger than the 5s Turnstile redemption convergence "
                            + "window; re-test later");
            return;
        }
        boolean needsCaptured = type != TestType.TOKEN_EMPTY && type != TestType.TOKEN_GARBAGE;
        if (needsCaptured && captured == null) {
            skip(result, type, "no genuine captured token available for this test");
            return;
        }

        HttpMessage probe = clone(template);
        if (probe == null) {
            skip(result, type, "clone failed");
            return;
        }
        if (tokenField != null) {
            List<String> family = tokenFieldsFor(record, template);
            if (family.isEmpty()) {
                family = List.of(tokenField);
            }
            for (String field : family) {
                String effective;
                if (type == TestType.TOKEN_EMPTY) {
                    effective = "";
                } else if (type == TestType.TOKEN_GARBAGE) {
                    effective = garbageFor(record);
                } else {
                    String fromCapture =
                            captured != null ? captured.getFieldValues().get(field) : null;
                    if (fromCapture == null && field.equals(tokenField) && captured != null) {
                        fromCapture = captured.getValue();
                    }
                    if (fromCapture == null) {
                        // A family member not present in the capture: leave template value.
                        continue;
                    }
                    effective = fromCapture;
                }
                if (!RequestMutator.setFieldValue(probe, field, effective)) {
                    skip(
                            result,
                            type,
                            "could not set token "
                                    + (field.equals(tokenField) ? "field" : "family field")
                                    + " '"
                                    + field
                                    + "'");
                    return;
                }
            }
        }
        if (tokenHeader != null) {
            String effective;
            if (type == TestType.TOKEN_EMPTY) {
                effective = "";
            } else if (type == TestType.TOKEN_GARBAGE) {
                effective = garbageFor(record);
            } else {
                effective = captured.getValue();
            }
            if (!RequestMutator.setToken(probe, null, tokenHeader, effective)) {
                skip(result, type, "could not set token header '" + tokenHeader + "'");
                return;
            }
        }
        if (tokenCookie != null) {
            String effective;
            if (type == TestType.TOKEN_EMPTY) {
                effective = "";
            } else if (type == TestType.TOKEN_GARBAGE) {
                effective = garbageFor(record);
            } else {
                effective = captured.getValue();
            }
            if (!RequestMutator.setCookie(probe, tokenCookie, effective)) {
                skip(result, type, "could not set token cookie '" + tokenCookie + "'");
                return;
            }
        }

        String label;
        if (type == TestType.TOKEN_EMPTY) {
            label = "token carrier(s) set to empty string";
        } else if (type == TestType.TOKEN_GARBAGE) {
            label = "token carrier(s) set to syntactically-plausible garbage";
        } else {
            label = "token carrier(s) set to " + describe(type) + " captured token";
        }
        send(result, type, label, probe, happy, blocked, onMatch, false);
    }

    private void doubleUseProbe(
            TestRunResult result,
            HttpMessage template,
            FormControlRecord record,
            String tokenField,
            String tokenHeader,
            String tokenCookie,
            ResponseFingerprint happy,
            ResponseFingerprint blocked) {
        if (tokenField == null && tokenHeader == null && tokenCookie == null) {
            skip(result, TestType.TOKEN_DOUBLE_USE, "not applicable: no token carrier");
            return;
        }
        if (isMultiUseVendorToken(record)) {
            skip(
                    result,
                    TestType.TOKEN_DOUBLE_USE,
                    "vendor token is a multi-use session credential; double-use not meaningful");
            return;
        }
        CapturedToken captured = tokenStore.latest(record.getKey());
        if (captured == null) {
            skip(
                    result,
                    TestType.TOKEN_DOUBLE_USE,
                    "no genuine captured token available for this test");
            return;
        }
        if ("turnstile".equals(record.getVendorId()) && captured.ageMs() < 5_000L) {
            skip(
                    result,
                    TestType.TOKEN_DOUBLE_USE,
                    "captured token is younger than the 5s Turnstile redemption convergence "
                            + "window; re-test later");
            return;
        }
        HttpMessage first = clone(template);
        if (first == null || !applyCapturedToken(first, record, template, tokenField, tokenHeader, tokenCookie)) {
            skip(result, TestType.TOKEN_DOUBLE_USE, "could not replay captured token");
            return;
        }
        ProbeResult firstResult =
                send(
                        result,
                        TestType.TOKEN_DOUBLE_USE,
                        "captured token replay 1 of 2 (double-use check)",
                        first,
                        happy,
                        blocked,
                        null,
                        false);
        if (firstResult == null
                || firstResult.rateLimited
                || firstResult.outcome.getVerdict() != Verdict.MATCHES_HAPPY) {
            return;
        }
        HttpMessage second = clone(template);
        if (second == null || !applyCapturedToken(second, record, template, tokenField, tokenHeader, tokenCookie)) {
            skip(result, TestType.TOKEN_DOUBLE_USE, "could not build second double-use probe");
            return;
        }
        send(
                result,
                TestType.TOKEN_DOUBLE_USE,
                DOUBLE_USE_SECOND,
                second,
                happy,
                blocked,
                FindingType.TOKEN_REUSE_ACCEPTED,
                false);
    }

    private void familyCorruptionProbe(
            TestRunResult result,
            HttpMessage template,
            FormControlRecord record,
            String tokenField,
            String tokenHeader,
            String tokenCookie,
            ResponseFingerprint happy,
            ResponseFingerprint blocked) {
        if (tokenField == null || tokenHeader != null || tokenCookie != null) {
            skip(
                    result,
                    TestType.TOKEN_FAMILY_CORRUPT,
                    "not applicable: requires a multi-field body token family");
            return;
        }
        List<String> family = tokenFieldsFor(record, template);
        if (family.size() < 2) {
            skip(
                    result,
                    TestType.TOKEN_FAMILY_CORRUPT,
                    "not applicable: single-field token control");
            return;
        }
        if (volumeCapped(result)) {
            skip(result, TestType.TOKEN_FAMILY_CORRUPT, "volume cap reached");
            result.markVolumeCapped();
            return;
        }
        if (config.isStopOnRateLimit() && runThrottled) {
            skip(result, TestType.TOKEN_FAMILY_CORRUPT, "run stopped after rate-limit");
            return;
        }
        CapturedToken captured = tokenStore.latest(record.getKey());
        if (captured == null) {
            skip(
                    result,
                    TestType.TOKEN_FAMILY_CORRUPT,
                    "no genuine captured token available for this test");
            return;
        }
        String member = null;
        for (String field : family) {
            if (!field.equals(tokenField) && captured.getFieldValues().containsKey(field)) {
                member = field;
                break;
            }
        }
        if (member == null) {
            skip(
                    result,
                    TestType.TOKEN_FAMILY_CORRUPT,
                    "no captured sibling token field available to corrupt");
            return;
        }
        HttpMessage probe = clone(template);
        if (probe == null) {
            skip(result, TestType.TOKEN_FAMILY_CORRUPT, "clone failed");
            return;
        }
        for (String field : family) {
            String value = captured.getFieldValues().get(field);
            if (value == null && field.equals(tokenField)) {
                value = captured.getValue();
            }
            if (value == null) {
                continue;
            }
            if (field.equals(member)) {
                value = garbageFor(record);
            }
            if (!RequestMutator.setFieldValue(probe, field, value)) {
                skip(
                        result,
                        TestType.TOKEN_FAMILY_CORRUPT,
                        "could not set token family field '" + field + "'");
                return;
            }
        }
        send(
                result,
                TestType.TOKEN_FAMILY_CORRUPT,
                "token family member '" + member + "' corrupted while other members replayed",
                probe,
                happy,
                blocked,
                FindingType.TOKEN_FAMILY_GAP,
                false);
    }

    private void branchProbe(
            TestRunResult result,
            HttpMessage template,
            FormControlRecord record,
            String tokenField,
            String tokenHeader,
            String tokenCookie,
            ResponseFingerprint happy,
            ResponseFingerprint blocked) {
        Pattern identityPattern = config.compiledIdentityPattern();
        String identityField = null;
        String knownValue = null;
        Set<String> excluded = new LinkedHashSet<>(record.getHoneypotFields());
        excluded.addAll(record.getTimeTrapFields());
        excluded.addAll(tokenFieldsFor(record, template));
        if (tokenField != null) {
            excluded.add(tokenField);
        }
        for (String name : RequestMutator.fieldNames(template)) {
            if (excluded.contains(name)) {
                continue;
            }
            String leaf = leafOf(name);
            if (CSRF_FIELD_NAME.matcher(name).find()
                    || CSRF_FIELD_NAME.matcher(leaf).find()
                    || ONE_TIME_FIELD_NAME.matcher(name).find()) {
                continue;
            }
            if (identityPattern.matcher(name).find()
                    || identityPattern.matcher(leaf).find()) {
                identityField = name;
                knownValue = RequestMutator.getFieldValue(template, name);
                break;
            }
        }
        if (identityField == null || knownValue == null || knownValue.isEmpty()) {
            skip(
                    result,
                    TestType.BRANCH_KNOWN,
                    "no identity field with a captured known value found");
            return;
        }

        String randomIdentity =
                identityField.toLowerCase().contains("mail")
                        ? "nosuchuser" + ThreadLocalRandom.current().nextInt(1000, 9999)
                                + "@example.invalid"
                        : "nosuchuser" + ThreadLocalRandom.current().nextInt(1000, 9999);

        // The absent-token baseline already sent the known identity value with no token; reuse its
        // fingerprint instead of spending a duplicate request. Only send a known probe when no
        // baseline fingerprint exists.
        HttpMessage knownResponse = absentResponse;
        if (knownResponse == null) {
            HttpMessage known = clone(template);
            if (known == null) {
                skip(result, TestType.BRANCH_KNOWN, "clone failed");
                return;
            }
            if ((tokenField != null || tokenHeader != null || tokenCookie != null)
                    && !removeTokenFromProbe(
                            known, record, template, tokenField, tokenHeader, tokenCookie)) {
                skip(result, TestType.BRANCH_KNOWN, "could not remove token carrier");
                return;
            }
            RequestMutator.setFieldValue(known, identityField, knownValue);
            ProbeResult knownResult =
                    send(result, TestType.BRANCH_KNOWN,
                            "absent token, known identity '" + knownValue + "'",
                            known, happy, blocked, null, false);
            if (knownResult == null || knownResult.rateLimited || knownResult.authLoss) {
                return;
            }
            knownResponse = known;
        }

        HttpMessage random = clone(template);
        if (random == null) {
            skip(result, TestType.BRANCH_RANDOM, "clone failed");
            return;
        }
        if ((tokenField != null || tokenHeader != null || tokenCookie != null)
                && !removeTokenFromProbe(
                        random, record, template, tokenField, tokenHeader, tokenCookie)) {
            skip(result, TestType.BRANCH_RANDOM, "could not remove token carrier");
            return;
        }
        RequestMutator.setFieldValue(random, identityField, randomIdentity);
        ProbeResult randomResult =
                send(result, TestType.BRANCH_RANDOM,
                        "absent token, unknown identity '" + randomIdentity + "'",
                        random, happy, blocked, null, false);
        if (randomResult == null || randomResult.rateLimited || randomResult.authLoss) {
            return;
        }
        // Equal replies are not a gap.
        if (sameReply(knownResponse, random)) {
            return;
        }
        // Remove both identities from both pages. A page that only echoes one is not a gap.
        // A short identity can also be a word of the fixed page text.
        ResponseFingerprint knownFp =
                comparator.fingerprint(knownResponse, knownValue, randomIdentity);
        ResponseFingerprint randomFp =
                comparator.fingerprint(random, knownValue, randomIdentity);
        boolean bothMarked =
                BaselineHeuristics.looksRejected(knownResponse, knownFp, null)
                        && BaselineHeuristics.looksRejected(random, randomFp, null);
        boolean sameMarkedPage = bothMarked && (knownFp.hasChallengeMarkers()
                && randomFp.hasChallengeMarkers());
        if (!sameMarkedPage && comparator.diverges(knownFp, randomFp)) {
            // The unguarded branch responds differently by input class: enumeration-adjacent gap.
            TestOutcome replacement =
                    randomResult.outcome.withFinding(
                            FindingType.BRANCH_GAP,
                            "Responses diverge between known and unknown identity while the "
                                    + "challenge token is absent.");
            replaceOutcome(result, randomResult.outcome, replacement);
            result.putProbe(FindingType.BRANCH_GAP, random);
        }
    }

    // True when two replies have the same status, redirect and body.
    private static boolean sameReply(HttpMessage a, HttpMessage b) {
        return statusCodeOf(a) == statusCodeOf(b)
                && java.util.Objects.equals(
                        a.getResponseHeader().getHeader("Location"),
                        b.getResponseHeader().getHeader("Location"))
                && a.getResponseBody().toString().equals(b.getResponseBody().toString());
    }

    /**
     * Verb gap: many actions accept their parameters on more than one verb, and the challenge
     * verification often lives only in the primary handler. The POST action is re-sent as a GET
     * with identical parameters and no token; acceptance means the control does not cover the
     * alternate verb.
     */
    private void verbProbe(
            TestRunResult result,
            HttpMessage template,
            FormControlRecord record,
            String tokenField,
            String tokenHeader,
            String tokenCookie,
            ResponseFingerprint happy,
            ResponseFingerprint blocked) {
        if (!"POST".equalsIgnoreCase(record.getMethod())) {
            skip(result, TestType.VERB_ALTERNATE, "action is not a POST (no alternate verb)");
            return;
        }
        if (volumeCapped(result)) {
            skip(result, TestType.VERB_ALTERNATE, "volume cap reached");
            result.markVolumeCapped();
            return;
        }
        HttpMessage probe = clone(template);
        if (probe == null) {
            skip(result, TestType.VERB_ALTERNATE, "clone failed");
            return;
        }
        LinkedHashMap<String, String> params = new LinkedHashMap<>();
        for (String name : RequestMutator.fieldNames(probe)) {
            String value = RequestMutator.getFieldValue(probe, name);
            if (value == null) {
                continue;
            }
            params.put(name, value);
        }
        if (tokenField != null) {
            for (String field : tokenFieldsFor(record, template)) {
                params.remove(field);
            }
            params.remove(tokenField);
        }
        if (params.isEmpty()) {
            skip(result, TestType.VERB_ALTERNATE, "no parameters to carry over");
            return;
        }
        try {
            URI uri = (URI) probe.getRequestHeader().getURI().clone();
            // Keep the parameters that the action URL already has, such as ?action=login.
            StringBuilder query = new StringBuilder();
            String existing = uri.getEscapedQuery();
            if (existing != null) {
                for (String pair : existing.split("&")) {
                    int eq = pair.indexOf('=');
                    String name = RequestMutator.decode(eq < 0 ? pair : pair.substring(0, eq));
                    if (!pair.isEmpty()
                            && !params.containsKey(name)
                            && !name.equals(tokenField)) {
                        query.append(pair).append('&');
                    }
                }
            }
            query.append(RequestMutator.encode(params));
            uri.setEscapedQuery(query.toString());
            probe.getRequestHeader().setURI(uri);
            probe.getRequestHeader().setMethod("GET");
            probe.getRequestBody().setBody("");
            probe.getRequestHeader().setHeader("Content-Type", null);
            probe.getRequestHeader().setHeader("Content-Length", null);
            if (tokenHeader != null) {
                probe.getRequestHeader().setHeader(tokenHeader, null);
            }
            if (tokenCookie != null) {
                RequestMutator.removeCookie(probe, tokenCookie);
            }
        } catch (Exception e) {
            skip(result, TestType.VERB_ALTERNATE, "could not build GET variant");
            return;
        }
        send(
                result,
                TestType.VERB_ALTERNATE,
                "action re-sent as GET with the same parameters, token absent",
                probe,
                happy,
                blocked,
                FindingType.VERB_GUARD_GAP,
                false);
    }

    /**
     * Replays the latest captured token into all configured carriers on a probe (used to combine
     * structural honeypot/time-trap probes with a token-guarded form).
     */
    private boolean applyCapturedToken(
            HttpMessage probe,
            FormControlRecord record,
            HttpMessage template,
            String tokenField,
            String tokenHeader,
            String tokenCookie) {
        CapturedToken captured = tokenStore.latest(record.getKey());
        if (captured == null) {
            return false;
        }
        if (tokenField != null) {
            List<String> family = tokenFieldsFor(record, template);
            if (family.isEmpty()) {
                family = List.of(tokenField);
            }
            for (String field : family) {
                String value = captured.getFieldValues().get(field);
                if (value == null && field.equals(tokenField)) {
                    value = captured.getValue();
                }
                if (value == null) {
                    continue;
                }
                if (!RequestMutator.setFieldValue(probe, field, value)) {
                    return false;
                }
            }
        }
        if (tokenHeader != null
                && !RequestMutator.setToken(probe, null, tokenHeader, captured.getValue())) {
            return false;
        }
        if (tokenCookie != null
                && !RequestMutator.setCookie(probe, tokenCookie, captured.getValue())) {
            return false;
        }
        return true;
    }

    private void honeypotProbe(
            TestRunResult result,
            HttpMessage template,
            FormControlRecord record,
            String tokenField,
            String tokenHeader,
            String tokenCookie,
            ResponseFingerprint happy,
            ResponseFingerprint blocked) {
        if (record.getHoneypotFields().isEmpty()) {
            return;
        }
        if (volumeCapped(result)) {
            skip(result, TestType.HONEYPOT_FILLED, "volume cap reached");
            result.markVolumeCapped();
            return;
        }
        HttpMessage probe = clone(template);
        if (probe == null) {
            skip(result, TestType.HONEYPOT_FILLED, "clone failed");
            return;
        }
        if ((tokenField != null || tokenHeader != null || tokenCookie != null)
                && !applyCapturedToken(
                        probe, record, template, tokenField, tokenHeader, tokenCookie)) {
            skip(
                    result,
                    TestType.HONEYPOT_FILLED,
                    "no captured token available to combine with the honeypot probe");
            return;
        }
        String fill = "botfill" + ThreadLocalRandom.current().nextInt(1000, 9999);
        for (String field : record.getHoneypotFields()) {
            if (!RequestMutator.setFieldValue(probe, field, fill)) {
                skip(
                        result,
                        TestType.HONEYPOT_FILLED,
                        "could not set honeypot field '" + field + "'");
                return;
            }
        }
        send(
                result,
                TestType.HONEYPOT_FILLED,
                "honeypot field(s) filled with '" + fill + "'",
                probe,
                happy,
                blocked,
                FindingType.DECORATIVE_HONEYPOT,
                false);
    }

    private void timeTrapProbe(
            TestRunResult result,
            HttpMessage template,
            FormControlRecord record,
            String tokenField,
            String tokenHeader,
            String tokenCookie,
            ResponseFingerprint happy,
            ResponseFingerprint blocked) {
        if (record.getTimeTrapFields().isEmpty()) {
            return;
        }
        if (volumeCapped(result)) {
            skip(result, TestType.TIME_TRAP, "volume cap reached");
            result.markVolumeCapped();
            return;
        }
        HttpMessage probe = clone(template);
        if (probe == null) {
            skip(result, TestType.TIME_TRAP, "clone failed");
            return;
        }
        if ((tokenField != null || tokenHeader != null || tokenCookie != null)
                && !applyCapturedToken(
                        probe, record, template, tokenField, tokenHeader, tokenCookie)) {
            skip(
                    result,
                    TestType.TIME_TRAP,
                    "no captured token available to combine with the time-trap probe");
            return;
        }
        for (String field : record.getTimeTrapFields()) {
            if (!RequestMutator.setFieldValue(probe, field, "0")) {
                skip(
                        result,
                        TestType.TIME_TRAP,
                        "could not set time-trap field '" + field + "'");
                return;
            }
        }
        send(
                result,
                TestType.TIME_TRAP,
                "time-trap field(s) set to 0 (expired)",
                probe,
                happy,
                blocked,
                FindingType.DECORATIVE_TIME_TRAP,
                false);
    }

    // --- helpers -------------------------------------------------------------

    private void skip(TestRunResult result, TestType type, String reason) {
        addOutcome(result, TestOutcome.skipped(type, reason));
    }

    private void addOutcome(TestRunResult result, TestOutcome outcome) {
        result.addOutcome(outcome);
        if (outcomeListener != null) {
            try {
                outcomeListener.onOutcome(outcome);
            } catch (RuntimeException ignored) {
                // UI listener failures must not break a test run.
            }
        }
    }

    private void replaceOutcome(TestRunResult result, TestOutcome oldOutcome, TestOutcome replacement) {
        result.replaceOutcome(oldOutcome, replacement);
        if (outcomeListener != null) {
            try {
                outcomeListener.onOutcomeReplaced(oldOutcome, replacement);
            } catch (RuntimeException ignored) {
                // UI listener failures must not break a test run.
            }
        }
    }

    private ProbeResult send(
            TestRunResult result,
            TestType type,
            String label,
            HttpMessage probe,
            ResponseFingerprint happy,
            ResponseFingerprint blocked,
            FindingType onMatch,
            boolean absentBaseline) {
        if (volumeCapped(result)) {
            skip(result, type, "volume cap reached");
            result.markVolumeCapped();
            return null;
        }
        if (config.isStopOnRateLimit() && runThrottled) {
            skip(result, type, "run stopped after rate-limit");
            return null;
        }
        if (cancelled.getAsBoolean() || Thread.currentThread().isInterrupted()) {
            skip(result, type, "cancelled by user");
            return null;
        }
        String modeBlock = ModeGuard.blockReason(currentActionUrl);
        if (modeBlock != null) {
            skip(result, type, modeBlock);
            return null;
        }
        try {
            pace();
            if (cancelled.getAsBoolean() || Thread.currentThread().isInterrupted()) {
                skip(result, type, "cancelled by user");
                return null;
            }
            if (budget != null && !budget.tryAcquire(currentHost)) {
                skip(result, type, "run/host budget or host cooldown reached");
                return null;
            }
            fixContentLength(probe);
            sender.send(probe);
        } catch (Exception e) {
            skip(result, type, "request failed: " + e.getMessage());
            return null;
        }
        lastSendNanos = System.nanoTime();
        result.incrementRequests();

        ResponseFingerprint fp = comparator.fingerprint(probe);
        boolean rateLimited = isRateLimited(probe);
        if (rateLimited) {
            if (budget != null) {
                budget.onRateLimited(currentHost);
            }
            if (config.isStopOnRateLimit()) {
                runThrottled = true;
            }
        }
        boolean authLoss = !rateLimited && looksLikeAuthLoss(probe, fp);
        // A server error or a firewall block proves nothing about an earlier finding.
        if (isUnexplainedError(probe, happy)) {
            noProof.add(type);
        }
        if (!rateLimited && !authLoss) {
            if (!noProof.contains(type)) {
                answered.add(type);
            }
            // The branch test reuses this response. A throttled reply must not be reused.
            if (absentBaseline) {
                absentResponse = probe;
            }
        }
        Verdict verdict;
        if (rateLimited) {
            // A throttled response says nothing about enforcement — never treat it as either
            // baseline, or the whole run's verdicts become unreliable.
            verdict = Verdict.INCONCLUSIVE;
        } else if (authLoss) {
            // Session/auth expired mid-run: compare nothing against stale baselines.
            verdict = Verdict.INCONCLUSIVE;
        } else if (absentBaseline) {
            // This response defines the blocked baseline.
            if (happy != null && fp.equals(happy)) {
                verdict = Verdict.MATCHES_HAPPY;
            } else if (BaselineHeuristics.looksRejected(probe, fp, happy)) {
                verdict = Verdict.MATCHES_BLOCKED;
            } else if (happy != null) {
                verdict = Verdict.DISTINCT;
            } else {
                verdict =
                        fp.getStatusClass() == 2
                                ? Verdict.POSSIBLE_BYPASS
                                : Verdict.INCONCLUSIVE;
            }
        } else {
            verdict = comparator.classify(fp, happy, blocked);
            if (verdict == Verdict.DISTINCT
                    && BaselineHeuristics.looksRejected(probe, fp, happy)) {
                // A different rejection page is still a rejection.
                verdict = Verdict.MATCHES_BLOCKED;
            }
        }

        FindingType finding = null;
        String note = "";
        String unclear = null;
        if (verdict == Verdict.MATCHES_HAPPY) {
            if (isRedirectBackToForm(fp)) {
                unclear = "Redirect back to the form; success and failure look the same.";
            } else if (fp.getStatusClass() == 3) {
                // A redirect response has an empty body. The Location target is weak proof.
                // Many sites redirect to one landing page after success and after a failed submit.
                // A session cookie can also cause the redirect, not the form. So do not confirm a
                // bypass from a redirect alone. Ask the tester to verify the submission by hand.
                unclear =
                        "Redirect-only match: the probe reached the success location with no body."
                                + " Captcha enforcement is not confirmed. Verify this submission"
                                + " manually.";
            } else if (suspectBaseline) {
                unclear = "The manual happy baseline is an error response; verdict withheld.";
            }
        } else if (verdict == Verdict.MATCHES_BLOCKED && replaysUsedToken) {
            unclear = "The probe replayed a used single-use token, which can cause the rejection.";
        }
        if (unclear != null) {
            verdict = Verdict.INCONCLUSIVE;
        }
        if (rateLimited) {
            boolean wafChallenge = isWafChallenge(probe);
            String retryAfter =
                    probe.getResponseHeader() == null
                            ? null
                            : probe.getResponseHeader().getHeader("Retry-After");
            note =
                    (wafChallenge
                                    ? "Target edge challenge intercepted this probe (HTTP "
                                    : "Target rate-limited this probe (HTTP ")
                            + statusCodeOf(probe)
                            + ")"
                            + (retryAfter != null ? " [Retry-After: " + retryAfter + "]" : "")
                            + (config.isStopOnRateLimit()
                                    ? "; remaining probes stopped."
                                    : "; verdict withheld.");
        } else if (authLoss) {
            note =
                    "Possible session/auth loss (HTTP "
                            + statusCodeOf(probe)
                            + " redirect to an authentication page); verdict withheld.";
        } else if (unclear != null) {
            note = unclear;
        } else if (verdict == Verdict.MATCHES_HAPPY) {
            finding = onMatch;
        } else if (verdict == Verdict.POSSIBLE_BYPASS) {
            // Without a happy baseline this is only a possibility, never a confirmed High finding.
            finding = null;
            note = NO_BASELINE_NOTE;
        } else if (verdict == Verdict.DISTINCT) {
            note = "Inconclusive: the response differs from both baselines. Review it.";
        } else if (verdict == Verdict.MATCHES_BLOCKED && oneTimeFieldPresent) {
            note = "The form has a one-time field. A used value can also cause this rejection.";
        }
        if (!runWarning.isEmpty()) {
            note = note.isEmpty() ? runWarning : runWarning + " " + note;
        }

        TestOutcome outcome =
                TestOutcome.ran(
                        type,
                        label,
                        summarizeRequest(probe),
                        summarizeResponse(probe),
                        verdict,
                        finding,
                        note,
                        probe.getRequestBody() == null ? "" : probe.getRequestBody().toString(),
                        probe.getResponseBody() == null ? "" : probe.getResponseBody().toString(),
                        probe.getRequestHeader() == null
                                ? ""
                                : probe.getRequestHeader().toString(),
                        probe.getResponseHeader() == null
                                ? ""
                                : probe.getResponseHeader().toString());
        addOutcome(result, outcome);
        if (finding != null) {
            result.putProbe(finding, probe);
        }
        return new ProbeResult(fp, outcome, rateLimited, authLoss);
    }

    // True for a 5xx reply, or a 403 reply that does not name the control.
    // A 403 that the happy page also gives is a normal reply.
    private static boolean isUnexplainedError(HttpMessage probe, ResponseFingerprint happy) {
        int status = statusCodeOf(probe);
        if (status >= 500) {
            return true;
        }
        if (status != 403 || (happy != null && happy.getStatusClass() == 4)) {
            return false;
        }
        return !NAMES_CONTROL.matcher(VisibleText.of(probe.getResponseBody().toString())).find();
    }

    private boolean isMultiUseVendorToken(FormControlRecord record) {
        return catalog.byId(record.getVendorId())
                .map(VendorDefinition::isMultiUseToken)
                .orElse(false);
    }

    /** Detects 401/407 or a redirect to an authentication page (login/session expiry). */
    private static boolean looksLikeAuthLoss(HttpMessage probe, ResponseFingerprint fp) {
        int status = statusCodeOf(probe);
        if (status == 401 || status == 407) {
            return true;
        }
        if (probe.getResponseHeader() == null || probe.getResponseHeader().isEmpty()) {
            return false;
        }
        String location = probe.getResponseHeader().getHeader("Location");
        if (location == null || location.isEmpty()) {
            return false;
        }
        if (fp.getRedirect() != ResponseFingerprint.RedirectClass.OTHER) {
            return false;
        }
        return location.matches("(?i).*(login|signin|sign-in|/auth|session).*");
    }

    /** 429/503 or an edge challenge page: the throttler/challenge intercepted the probe. */
    private static boolean isRateLimited(HttpMessage probe) {
        int status = statusCodeOf(probe);
        if (status == 429 || status == 503) {
            return true;
        }
        return status == 403 && isWafChallenge(probe);
    }

    /** Detects common edge challenge responses (Cloudflare managed challenge etc.). */
    private static boolean isWafChallenge(HttpMessage probe) {
        if (probe == null
                || probe.getResponseHeader() == null
                || probe.getResponseHeader().isEmpty()) {
            return false;
        }
        String mitigated = probe.getResponseHeader().getHeader("cf-mitigated");
        return mitigated != null && mitigated.equalsIgnoreCase("challenge");
    }

    private static int statusCodeOf(HttpMessage probe) {
        if (probe.getResponseHeader() == null || probe.getResponseHeader().isEmpty()) {
            return 0;
        }
        return probe.getResponseHeader().getStatusCode();
    }

    private boolean configEnabled(TestType type) {
        switch (type) {
            case TOKEN_EMPTY:
                return config.isTestEmpty();
            case TOKEN_GARBAGE:
                return config.isTestGarbage();
            case TOKEN_REPLAY:
                return config.isTestReplay();
            case TOKEN_CROSS_CONTEXT:
                return config.isTestCrossContext();
            case TOKEN_STALE:
                return config.isTestStale();
            case TOKEN_FAMILY_CORRUPT:
                return config.isTestFamilyCorrupt();
            case TOKEN_CROSS_SESSION:
                return config.isTestCrossSession();
            default:
                return true;
        }
    }

    private boolean volumeCapped(TestRunResult result) {
        return result.getRequestsSent() >= config.getMaxRequestsPerAction();
    }

    private TokenShape shapeOf(FormControlRecord record) {
        return catalog.byId(record.getVendorId())
                .map(v -> v.getTokenShape())
                .orElse(TokenShape.FREE_TEXT);
    }

    private String garbageFor(FormControlRecord record) {
        return GarbageTokens.generate(shapeOf(record), ThreadLocalRandom.current());
    }

    private static String describe(TestType type) {
        switch (type) {
            case TOKEN_REPLAY:
                return "an already-used";
            case TOKEN_CROSS_CONTEXT:
                return "a cross-context";
            case TOKEN_STALE:
                return "an aged";
            default:
                return "a";
        }
    }

    private static HttpMessage clone(HttpMessage msg) {
        return msg == null ? null : msg.cloneAll();
    }

    private static String summarizeRequest(HttpMessage msg) {
        return msg.getRequestHeader().getMethod()
                + " "
                + msg.getRequestHeader().getURI()
                + " ("
                + (msg.getRequestBody() == null ? 0 : msg.getRequestBody().length())
                + "B body)";
    }

    private static String summarizeResponse(HttpMessage msg) {
        if (msg.getResponseHeader() == null || msg.getResponseHeader().isEmpty()) {
            return "no response";
        }
        return "HTTP "
                + msg.getResponseHeader().getStatusCode()
                + " ("
                + (msg.getResponseBody() == null ? 0 : msg.getResponseBody().length())
                + "B body)";
    }
}
