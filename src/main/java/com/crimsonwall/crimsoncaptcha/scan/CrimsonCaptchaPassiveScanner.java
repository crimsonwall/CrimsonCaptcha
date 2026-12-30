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
package com.crimsonwall.crimsoncaptcha.scan;

import com.crimsonwall.crimsoncaptcha.ExtensionCrimsonCaptcha;
import com.crimsonwall.crimsoncaptcha.alert.FindingType;
import com.crimsonwall.crimsoncaptcha.catalog.ControlFamily;
import com.crimsonwall.crimsoncaptcha.catalog.ControlStore;
import com.crimsonwall.crimsoncaptcha.catalog.DetectionCatalog;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.detect.FormParser;
import com.crimsonwall.crimsoncaptcha.detect.FormParser.ParsedForm;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import net.htmlparser.jericho.Source;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.zaproxy.zap.extension.pscan.PluginPassiveScanner;

/**
 * Passive rule that fingerprints which anti-automation control guards each observed form and
 * builds the control catalog. Detection is silent catalog building; the single passive finding
 * is vendor test-key acceptance (a control that never actually challenges anyone).
 */
public class CrimsonCaptchaPassiveScanner extends PluginPassiveScanner {

    private static final int PLUGIN_ID = 60300;

    /** Bodies larger than this are skipped to keep proxy-speed scanning viable. */
    private static final int MAX_BODY = 2_000_000;

    private volatile ExtensionCrimsonCaptcha extension;

    /** Instantiated by ZAP through the add-on manifest; the extension is resolved lazily. */
    public CrimsonCaptchaPassiveScanner() {}

    private ExtensionCrimsonCaptcha extension() {
        ExtensionCrimsonCaptcha ext = extension;
        if (ext == null) {
            ext =
                    (ExtensionCrimsonCaptcha)
                            Control.getSingleton()
                                    .getExtensionLoader()
                                    .getExtension(ExtensionCrimsonCaptcha.NAME);
            if (ext != null) {
                extension = ext;
            }
        }
        return ext;
    }

    @Override
    public int getPluginId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return Constant.messages.getString("crimsoncaptcha.pscan.name");
    }

    @Override
    public void scanHttpRequestSend(HttpMessage msg, int id) {
        // Detection is response-side only.
    }

    @Override
    public void scanHttpResponseReceive(HttpMessage msg, int id, Source source) {
        ExtensionCrimsonCaptcha ext = extension();
        if (ext == null || !ext.getCaptchaConfig().isPassiveEnabled()) {
            return;
        }
        if (ext.getCaptchaConfig().isScopeOnlyCatalog() && !inScope(msg)) {
            return;
        }
        HttpResponseHeader header = msg.getResponseHeader();
        if (header == null || header.isEmpty()) {
            return;
        }
        String body = msg.getResponseBody() == null ? "" : msg.getResponseBody().toString();
        if (body.isEmpty() || body.length() > MAX_BODY) {
            return;
        }
        String contentType = header.getHeader("Content-Type");
        // JavaScript bundles are fingerprinted too: SPA apps configure widgets (and site keys)
        // in script rather than in server-rendered HTML.
        boolean scannable =
                contentType == null
                        || contentType.toLowerCase(Locale.ROOT).contains("html")
                        || contentType.toLowerCase(Locale.ROOT).contains("text")
                        || contentType.toLowerCase(Locale.ROOT).contains("javascript")
                        || body.contains("<form");
        if (!scannable) {
            return;
        }

        String baseUrl = msg.getRequestHeader().getURI().toString();
        List<DetectionCatalog.VendorHit> hits = ext.getFingerprinter().fingerprint(body);

        // Report-only page-level controls (edge interstitials, behavioural scripts).
        upsertReportOnlyPages(ext, msg, baseUrl, hits);
        upsertEdgeHeaderRecords(ext, msg, baseUrl);

        Map<String, DetectionCatalog.VendorHit> cookieHits = tokenCookies(ext, msg);
        List<FormControlRecord> pageRecords = new ArrayList<>();
        for (ParsedForm form : FormParser.parse(body, baseUrl)) {
            FormControlRecord record = upsertFormRecord(ext, msg, form, hits, baseUrl, cookieHits);
            if (record != null) {
                pageRecords.add(record);
            }
        }

        // The one passive finding: documented always-pass test keys in a real page.
        for (DetectionCatalog.VendorHit hit : hits) {
            if (hit.isTestKey()
                    && ("PASS".equals(hit.testKey.behavior)
                            || "PASSIVE".equals(hit.testKey.behavior))) {
                raiseTestKeyAlert(ext, msg, hit, pageRecords, baseUrl);
            }
        }
    }

    /** Finds response Set-Cookie headers whose cookie name is a recognized token carrier. */
    private static Map<String, DetectionCatalog.VendorHit> tokenCookies(
            ExtensionCrimsonCaptcha ext, HttpMessage msg) {
        Map<String, DetectionCatalog.VendorHit> out = new LinkedHashMap<>();
        if (msg.getResponseHeader() == null) {
            return out;
        }
        for (org.parosproxy.paros.network.HttpHeaderField h :
                msg.getResponseHeader().getHeaders()) {
            if (h.getName() == null || !h.getName().equalsIgnoreCase("Set-Cookie")) {
                continue;
            }
            String value = h.getValue() == null ? "" : h.getValue();
            int semi = value.indexOf(';');
            String pair = semi < 0 ? value : value.substring(0, semi);
            int eq = pair.indexOf('=');
            String name = (eq < 0 ? pair : pair.substring(0, eq)).trim();
            if (name.isEmpty()) {
                continue;
            }
            DetectionCatalog.VendorHit owner = ext.getFingerprinter().tokenCookieOwner(name);
            if (owner != null) {
                out.put(name, owner);
            }
        }
        return out;
    }

    private FormControlRecord upsertFormRecord(
            ExtensionCrimsonCaptcha ext,
            HttpMessage msg,
            ParsedForm form,
            List<DetectionCatalog.VendorHit> hits,
            String baseUrl,
            Map<String, DetectionCatalog.VendorHit> cookieHits) {
        String actionUrl = form.actionUrl;
        String urlKey = ControlStore.normaliseUrl(actionUrl);
        String host = ControlStore.hostOf(actionUrl);
        if (urlKey == null || urlKey.isEmpty() || host == null) {
            return null;
        }

        // Prefer a vendor that both hit the page and owns one of the form's fields;
        // fall back to a token-field owner, then to any page hit. Iterate the form's fields in
        // document order so the chosen token field is deterministic for multi-field controls.
        DetectionCatalog.VendorHit chosen = null;
        String tokenField = null;
        String tokenCookie = null;
        DetectionCatalog.VendorHit firstOwner = null;
        String firstOwnerField = null;
        Map<String, DetectionCatalog.VendorHit> fieldOwners = new LinkedHashMap<>();
        for (String field : form.fields.keySet()) {
            List<DetectionCatalog.VendorHit> owners =
                    ext.getFingerprinter().tokenFieldOwners(field);
            if (owners.isEmpty()) {
                continue;
            }
            DetectionCatalog.VendorHit matchedOnPage = null;
            for (DetectionCatalog.VendorHit owner : owners) {
                if (hitOnPage(hits, owner.vendor.getId())) {
                    matchedOnPage = owner;
                    break;
                }
            }
            DetectionCatalog.VendorHit owner = matchedOnPage != null ? matchedOnPage : owners.get(0);
            fieldOwners.put(field, owner);
            if (firstOwner == null) {
                firstOwner = owner;
                firstOwnerField = field;
            }
            if (matchedOnPage != null) {
                chosen = matchedOnPage;
                tokenField = field;
                break;
            }
        }
        if (chosen == null && firstOwner != null) {
            chosen = firstOwner;
            tokenField = firstOwnerField;
        }
        if (chosen == null) {
            for (DetectionCatalog.VendorHit hit : hits) {
                if (!hit.vendor.getTokenFieldPatterns().isEmpty() || !hit.vendor.isReportOnly()) {
                    chosen = hit;
                    break;
                }
            }
        }

        if (chosen != null) {
            for (Map.Entry<String, DetectionCatalog.VendorHit> e : cookieHits.entrySet()) {
                if (e.getValue().vendor.getId().equals(chosen.vendor.getId())) {
                    tokenCookie = e.getKey();
                    break;
                }
            }
        }

        ControlFamily family;
        String vendorId = "";
        String vendorName = "";
        String siteKey = null;
        boolean reportOnly = false;
        if (chosen != null) {
            family = chosen.vendor.getFamily();
            vendorId = chosen.vendor.getId();
            vendorName = chosen.vendor.getVendor();
            siteKey = cleanSiteKey(chosen.siteKey);
            reportOnly = chosen.vendor.isReportOnly();
        } else if (!form.honeypotFields.isEmpty()) {
            family = ControlFamily.HONEYPOT;
            vendorName = "Honeypot (structural)";
        } else if (!form.timeTrapFields.isEmpty()) {
            family = ControlFamily.TIME_TRAP;
            vendorName = "Time trap (structural)";
        } else {
            // Unguarded form — nothing to catalogue.
            return null;
        }

        FormControlRecord record =
                new FormControlRecord(
                        ControlStore.keyFor(form.method, urlKey),
                        host,
                        urlKey,
                        form.method,
                        family);
        record.setVendorId(vendorId);
        record.setVendorName(vendorName);
        record.setSiteKey(siteKey);
        record.setTokenField(tokenField);
        record.setTokenCookie(tokenCookie);
        record.setEvidence(chosen == null ? "" : chosen.evidence);
        record.setReportOnly(reportOnly);
        record.setFields(new LinkedHashMap<>(form.fields));
        record.setHoneypotFields(form.honeypotFields);
        record.setTimeTrapFields(form.timeTrapFields);
        record.setBodyType(
                form.multipart
                        ? FormControlRecord.BodyType.MULTIPART
                        : FormControlRecord.BodyType.FORM);
        record.setSourcePageUrl(baseUrl);
        if (msg.getHistoryRef() != null) {
            record.setSourceHistoryId(msg.getHistoryRef().getHistoryId());
        }
        return ext.getControlStore().upsert(record);
    }

    // A site key comes from the page. Keep only the characters that real keys use.
    private static String cleanSiteKey(String siteKey) {
        if (siteKey == null) {
            return null;
        }
        String clean = siteKey.replaceAll("[^0-9A-Za-z_./:-]", "");
        return clean.length() > 200 ? clean.substring(0, 200) : clean;
    }

    /** Detect edge challenge headers (Cloudflare / AWS WAF) and catalogue them as report-only. */
    private void upsertEdgeHeaderRecords(
            ExtensionCrimsonCaptcha ext, HttpMessage msg, String baseUrl) {
        if (msg.getResponseHeader() == null) {
            return;
        }
        String cfMitigated = msg.getResponseHeader().getHeader("cf-mitigated");
        if (cfMitigated != null && cfMitigated.toLowerCase(Locale.ROOT).contains("challenge")) {
            upsertEdgeRecord(
                    ext,
                    msg,
                    baseUrl,
                    "cloudflare-managed",
                    "Cloudflare Managed Challenge",
                    ControlFamily.EDGE_INTERSTITIAL,
                    "header cf-mitigated: " + cfMitigated);
        }
        String awsAction = msg.getResponseHeader().getHeader("x-amzn-waf-action");
        if (awsAction != null) {
            String action = awsAction.toLowerCase(Locale.ROOT);
            if (action.contains("captcha") || action.contains("challenge")) {
                upsertEdgeRecord(
                        ext,
                        msg,
                        baseUrl,
                        "aws-waf",
                        "AWS WAF Challenge/CAPTCHA",
                        ControlFamily.EDGE_INTERSTITIAL,
                        "header x-amzn-waf-action: " + awsAction);
            }
        }
    }

    private void upsertEdgeRecord(
            ExtensionCrimsonCaptcha ext,
            HttpMessage msg,
            String baseUrl,
            String vendorId,
            String vendorName,
            ControlFamily family,
            String evidence) {
        String urlKey = ControlStore.normaliseUrl(baseUrl);
        String host = ControlStore.hostOf(baseUrl);
        if (urlKey == null || urlKey.isEmpty() || host == null) {
            return;
        }
        String method = msg.getRequestHeader() == null ? "GET" : msg.getRequestHeader().getMethod();
        FormControlRecord record =
                new FormControlRecord(
                        ControlStore.keyFor(method, urlKey), host, urlKey, method, family);
        record.setVendorId(vendorId);
        record.setVendorName(vendorName);
        record.setEvidence(evidence);
        record.setReportOnly(true);
        record.setSourcePageUrl(baseUrl);
        if (msg.getHistoryRef() != null) {
            record.setSourceHistoryId(msg.getHistoryRef().getHistoryId());
        }
        ext.getControlStore().upsert(record);
    }

    private void upsertReportOnlyPages(
            ExtensionCrimsonCaptcha ext,
            HttpMessage msg,
            String baseUrl,
            List<DetectionCatalog.VendorHit> hits) {
        for (DetectionCatalog.VendorHit hit : hits) {
            if (!hit.vendor.isReportOnly()) {
                continue;
            }
            String urlKey = ControlStore.normaliseUrl(baseUrl);
            String host = ControlStore.hostOf(baseUrl);
            if (urlKey == null || urlKey.isEmpty() || host == null) {
                continue;
            }
            FormControlRecord record =
                    new FormControlRecord(
                            ControlStore.keyFor(msg.getRequestHeader().getMethod(), urlKey),
                            host,
                            urlKey,
                            msg.getRequestHeader().getMethod(),
                            hit.vendor.getFamily());
            record.setVendorId(hit.vendor.getId());
            record.setVendorName(hit.vendor.getVendor());
            record.setEvidence(hit.evidence);
            record.setReportOnly(true);
            if (msg.getHistoryRef() != null) {
                record.setSourceHistoryId(msg.getHistoryRef().getHistoryId());
            }
            ext.getControlStore().upsert(record);
        }
    }

    private static boolean hitOnPage(List<DetectionCatalog.VendorHit> hits, String vendorId) {
        for (DetectionCatalog.VendorHit hit : hits) {
            if (hit.vendor.getId().equals(vendorId)) {
                return true;
            }
        }
        return false;
    }

    /** Fails open: when scope cannot be determined, the response is catalogued. */
    private static boolean inScope(HttpMessage msg) {
        try {
            return org.parosproxy.paros.model.Model.getSingleton()
                    .getSession()
                    .isInScope(msg.getRequestHeader().getURI().toString());
        } catch (Exception e) {
            return true;
        }
    }

    private void raiseTestKeyAlert(
            ExtensionCrimsonCaptcha ext,
            HttpMessage msg,
            DetectionCatalog.VendorHit hit,
            List<FormControlRecord> pageRecords,
            String baseUrl) {
        String host = ControlStore.hostOf(baseUrl);
        String dedupKey = host + "|" + hit.siteKey;
        if (!ext.getRaisedTestKeys().add(dedupKey)) {
            return;
        }
        newAlert()
                .setAlertRef(FindingType.TEST_KEY.alertRef())
                .setRisk(Alert.RISK_MEDIUM)
                .setConfidence(Alert.CONFIDENCE_HIGH)
                .setCweId(693)
                .setName(Constant.messages.getString("crimsoncaptcha.finding.test-key.name"))
                .setDescription(
                        Constant.messages.getString(
                                "crimsoncaptcha.finding.test-key.desc",
                                hit.vendor.getVendor(),
                                hit.siteKey))
                .setSolution(Constant.messages.getString("crimsoncaptcha.finding.test-key.sol"))
                .setReference("https://github.com/crimsonwall/crimsoncaptcha")
                .setUri(baseUrl)
                .setEvidence(hit.siteKey)
                .raise();
        for (FormControlRecord record : pageRecords) {
            record.addFinding(FindingType.TEST_KEY.name());
        }
        ext.getControlStore().refresh();
    }

    @Override
    public boolean appliesToHistoryType(int historyType) {
        return true;
    }
}
