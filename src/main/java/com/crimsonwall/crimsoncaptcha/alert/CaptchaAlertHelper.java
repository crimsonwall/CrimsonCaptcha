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
package com.crimsonwall.crimsoncaptcha.alert;

import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.test.TestOutcome;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.Alert;
import org.apache.commons.httpclient.URI;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.alert.ExtensionAlert;

/**
 * Raises manual-path findings as ZAP Alerts via the alert extension, de-duplicated by finding
 * type and guarded action so a re-test does not spam the alert tree.
 */
public class CaptchaAlertHelper {

    private static final Logger LOGGER = LogManager.getLogger(CaptchaAlertHelper.class);

    private static final int MAX_EVIDENCE = 200;

    // Each raised finding, with the address and name of its alert.
    private final Map<String, String> raised = new ConcurrentHashMap<>();

    /**
     * Raises an alert for a finding on a catalogued form.
     *
     * @param type the gap found
     * @param record the guarded form it was found on
     * @param outcome the probe outcome that confirmed it (may be {@code null} for catalog-only
     *     findings)
     * @return {@code true} when an alert was raised (not a duplicate)
     */
    public boolean raiseFinding(FindingType type, FormControlRecord record, TestOutcome outcome) {
        if (!type.isActiveFinding()) {
            return false;
        }
        String dedupKey = type.name() + "|" + record.getKey();
        if (raised.containsKey(dedupKey)) {
            return false;
        }

        ExtensionAlert extAlert =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionAlert.class);
        if (extAlert == null) {
            return false;
        }

        String prefix = "crimsoncaptcha.finding." + type.keySuffix();
        int confidence = type.getDefaultConfidence();
        String note = outcome == null ? "" : outcome.getNote();
        if (!note.isEmpty()) {
            confidence = Alert.CONFIDENCE_MEDIUM;
        }

        try {
            // Alert(int) takes the registered ZAP plugin ID; the per-finding type is carried by
            // alertRef so alerts group under the rule and remain distinguishable in reports.
            Alert alert = new Alert(type.pluginId());
            alert.setAlertRef(type.alertRef());
            alert.setName(Constant.messages.getString(prefix + ".name"));
            alert.setRisk(type.getDefaultRisk());
            alert.setConfidence(confidence);
            alert.setDescription(buildDescription(type, record, outcome));
            alert.setSolution(Constant.messages.getString(prefix + ".sol"));
            alert.setReference("https://github.com/crimsonwall/crimsoncaptcha");
            alert.setCweId(693);
            alert.setTags(Map.of("crimsoncaptcha", type.keySuffix()));
            alert.setEvidence(buildEvidence(record, outcome));
            // ZAP rejects an alert that has no HTTP message.
            alert.setMessage(messageFor(record));
            alert.setUri(record.getActionUrl());
            if (record.getSourceHistoryId() > 0) {
                alert.setSourceHistoryId(record.getSourceHistoryId());
            }
            extAlert.alertFound(alert, null);
            raised.put(dedupKey, alert.getUri() + "\n" + alert.getName());
            LOGGER.info("Crimson Captcha finding {} on {}", type, record.getActionUrl());
            return true;
        } catch (Exception e) {
            LOGGER.warn("Failed to raise Crimson Captcha alert", e);
            return false;
        }
    }

    /**
     * Returns the message for an alert: the baseline submission, else the stored request, else a
     * plain request for the guarded action.
     */
    static HttpMessage messageFor(FormControlRecord record) throws Exception {
        if (record.getSourceHistoryId() > 0) {
            try {
                return new HistoryReference(record.getSourceHistoryId()).getHttpMessage();
            } catch (Exception e) {
                LOGGER.debug("History entry is not available: {}", e.getMessage());
            }
        }
        HttpMessage template = record.getRequestTemplate();
        if (template != null) {
            return template.cloneRequest();
        }
        return new HttpMessage(new URI(record.getActionUrl(), true));
    }

    private static String buildDescription(
            FindingType type, FormControlRecord record, TestOutcome outcome) {
        String prefix = "crimsoncaptcha.finding." + type.keySuffix();
        StringBuilder sb = new StringBuilder();
        sb.append(Constant.messages.getString(prefix + ".desc"));
        sb.append("\n\nGuarded action: ")
                .append(record.getMethod())
                .append(' ')
                .append(record.getActionUrl());
        if (!record.getVendorName().isEmpty()) {
            sb.append("\nControl: ").append(record.getVendorName());
            if (record.getSiteKey() != null) {
                sb.append(" (site key: ").append(record.getSiteKey()).append(')');
            }
        }
        if (outcome != null) {
            sb.append("\nProbe: ").append(outcome.getLabel());
            sb.append("\nResponse: ").append(outcome.getResponseSummary());
            if (!outcome.getNote().isEmpty()) {
                sb.append("\nNote: ").append(outcome.getNote());
            }
        }
        return sb.toString();
    }

    private static String buildEvidence(FormControlRecord record, TestOutcome outcome) {
        String evidence = record.getEvidence();
        if (outcome != null && !outcome.getResponseSummary().isEmpty()) {
            evidence = outcome.getResponseSummary();
        }
        if (evidence == null) {
            evidence = "";
        }
        return evidence.length() > MAX_EVIDENCE ? evidence.substring(0, MAX_EVIDENCE) : evidence;
    }

    /** Forgets the finding of a deleted alert, so a new test can raise it again. */
    public void forget(String uri, String name) {
        raised.values().remove(uri + "\n" + name);
    }

    /** Clears de-duplication state (session change or deletion of all alerts). */
    public void clearDedup() {
        raised.clear();
    }
}
