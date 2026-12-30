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
package com.crimsonwall.crimsoncaptcha.catalog;

import com.crimsonwall.crimsoncaptcha.test.ResponseFingerprint;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.parosproxy.paros.network.HttpMessage;

/**
 * One catalogued form/endpoint and the anti-automation control guarding it.
 *
 * <p>Records are built from passively scanned form pages and refined when a genuine submission
 * of the form is observed through the proxy (field values, request template, happy-path
 * fingerprint).
 */
public final class FormControlRecord {

    /** Request body encoding of the guarded action. */
    public enum BodyType {
        FORM,
        JSON,
        MULTIPART,
        OTHER
    }

    private final String key;
    private final String host;
    private final String actionUrl;
    private final String method;

    private volatile String vendorId = "";
    private volatile String vendorName = "";
    private volatile ControlFamily family;
    private volatile String siteKey;
    private volatile String tokenField;
    private volatile String tokenHeader;
    private volatile String tokenCookie;
    private volatile String evidence = "";
    private volatile boolean reportOnly;
    private volatile int sourceHistoryId;
    /** URL of the page the form was found on (used to refresh anti-CSRF/one-time fields). */
    private volatile String sourcePageUrl;
    private volatile long firstSeen;
    private volatile long lastSeen;

    private volatile LinkedHashMap<String, String> fields = new LinkedHashMap<>();
    private volatile BodyType bodyType = BodyType.FORM;
    private final List<String> honeypotFields = new ArrayList<>();
    private final List<String> timeTrapFields = new ArrayList<>();

    /** Clone of the last genuine request observed for this action (request side only). */
    private volatile HttpMessage requestTemplate;

    /** True when saved state left out the credentials of the request. */
    private volatile boolean needsCapture;

    /** Fingerprint of the last genuine (happy-path) response, set when a token was captured. */
    private volatile ResponseFingerprint happyFingerprint;

    /** How the happy baseline was obtained (automatic capture or explicit user action). */
    public enum BaselineSource {
        AUTO,
        MANUAL
    }

    private volatile BaselineSource baselineSource;
    private volatile long baselineCapturedAt;
    private volatile int baselineHistoryId;
    private final List<BaselineSnapshot> baselineHistory = new ArrayList<>();

    private volatile long lastTested;
    private volatile String lastTestSummary = "";
    private volatile String previousLastTestSummary = "";
    private volatile Set<String> previousFindings = Set.of();
    private volatile TriageStatus triageStatus = TriageStatus.OPEN;
    private volatile String triageNote = "";
    private final Set<String> findings = ConcurrentHashMap.newKeySet();

    public FormControlRecord(
            String key, String host, String actionUrl, String method, ControlFamily family) {
        this.key = key;
        this.host = host;
        this.actionUrl = actionUrl;
        this.method = method == null ? "POST" : method.toUpperCase();
        this.family = family;
        long now = System.currentTimeMillis();
        this.firstSeen = now;
        this.lastSeen = now;
    }

    public String getKey() {
        return key;
    }

    public String getHost() {
        return host;
    }

    public String getActionUrl() {
        return actionUrl;
    }

    public String getMethod() {
        return method;
    }

    public String getVendorId() {
        return vendorId;
    }

    public void setVendorId(String vendorId) {
        this.vendorId = vendorId == null ? "" : vendorId;
    }

    public String getVendorName() {
        return vendorName;
    }

    public void setVendorName(String vendorName) {
        this.vendorName = vendorName == null ? "" : vendorName;
    }

    public ControlFamily getFamily() {
        return family;
    }

    public void setFamily(ControlFamily family) {
        this.family = family;
    }

    public String getSiteKey() {
        return siteKey;
    }

    public void setSiteKey(String siteKey) {
        this.siteKey = siteKey;
    }

    public String getTokenField() {
        return tokenField;
    }

    public void setTokenField(String tokenField) {
        this.tokenField = tokenField;
    }

    /** Request header carrying the challenge token, when it is not a body field. */
    public String getTokenHeader() {
        return tokenHeader;
    }

    public void setTokenHeader(String tokenHeader) {
        this.tokenHeader = tokenHeader;
    }

    /** Cookie carrying the challenge/clearance token, when it is not a body field or header. */
    public String getTokenCookie() {
        return tokenCookie;
    }

    public void setTokenCookie(String tokenCookie) {
        this.tokenCookie = tokenCookie;
    }

    public String getEvidence() {
        return evidence;
    }

    public void setEvidence(String evidence) {
        this.evidence = evidence == null ? "" : evidence;
    }

    public boolean isReportOnly() {
        return reportOnly;
    }

    public void setReportOnly(boolean reportOnly) {
        this.reportOnly = reportOnly;
    }

    public int getSourceHistoryId() {
        return sourceHistoryId;
    }

    public void setSourceHistoryId(int sourceHistoryId) {
        this.sourceHistoryId = sourceHistoryId;
    }

    public String getSourcePageUrl() {
        return sourcePageUrl;
    }

    public void setSourcePageUrl(String sourcePageUrl) {
        this.sourcePageUrl = sourcePageUrl;
    }

    public long getFirstSeen() {
        return firstSeen;
    }

    public long getLastSeen() {
        return lastSeen;
    }

    public void touch() {
        this.lastSeen = System.currentTimeMillis();
    }

    public LinkedHashMap<String, String> getFields() {
        synchronized (this) {
            return new LinkedHashMap<>(fields);
        }
    }

    public void setFields(LinkedHashMap<String, String> fields) {
        synchronized (this) {
            this.fields = new LinkedHashMap<>(fields);
        }
    }

    public BodyType getBodyType() {
        return bodyType;
    }

    public void setBodyType(BodyType bodyType) {
        this.bodyType = bodyType;
    }

    public List<String> getHoneypotFields() {
        synchronized (honeypotFields) {
            return new ArrayList<>(honeypotFields);
        }
    }

    public void setHoneypotFields(List<String> names) {
        synchronized (honeypotFields) {
            honeypotFields.clear();
            honeypotFields.addAll(names);
        }
    }

    public List<String> getTimeTrapFields() {
        synchronized (timeTrapFields) {
            return new ArrayList<>(timeTrapFields);
        }
    }

    public void setTimeTrapFields(List<String> names) {
        synchronized (timeTrapFields) {
            timeTrapFields.clear();
            timeTrapFields.addAll(names);
        }
    }

    public HttpMessage getRequestTemplate() {
        return requestTemplate;
    }

    public boolean isNeedsCapture() {
        return needsCapture;
    }

    public void setNeedsCapture(boolean needsCapture) {
        this.needsCapture = needsCapture;
    }

    public void setRequestTemplate(HttpMessage requestTemplate) {
        if (requestTemplate != null) {
            needsCapture = false;
        }
        this.requestTemplate = requestTemplate;
    }

    public ResponseFingerprint getHappyFingerprint() {
        return happyFingerprint;
    }

    public void setHappyFingerprint(ResponseFingerprint happyFingerprint) {
        this.happyFingerprint = happyFingerprint;
    }

    /** Adopts a happy baseline and appends it to the bounded baseline history. */
    public void recordBaseline(
            ResponseFingerprint fingerprint, BaselineSource source, long capturedAt, int historyId) {
        this.happyFingerprint = fingerprint;
        this.baselineSource = source == null ? BaselineSource.AUTO : source;
        this.baselineCapturedAt = capturedAt;
        this.baselineHistoryId = historyId;
        synchronized (baselineHistory) {
            baselineHistory.add(new BaselineSnapshot(this.baselineSource, capturedAt, historyId, fingerprint));
            while (baselineHistory.size() > 10) {
                baselineHistory.remove(0);
            }
        }
    }

    public List<BaselineSnapshot> getBaselineHistory() {
        synchronized (baselineHistory) {
            return new ArrayList<>(baselineHistory);
        }
    }

    /** Restores baseline history entries during persistence load without re-appending. */
    public void restoreBaselineHistory(List<BaselineSnapshot> history) {
        synchronized (baselineHistory) {
            baselineHistory.clear();
            if (history != null) {
                baselineHistory.addAll(history);
            }
        }
    }

    public BaselineSource getBaselineSource() {
        return baselineSource;
    }

    public void setBaselineSource(BaselineSource baselineSource) {
        this.baselineSource = baselineSource;
    }

    public long getBaselineCapturedAt() {
        return baselineCapturedAt;
    }

    public void setBaselineCapturedAt(long baselineCapturedAt) {
        this.baselineCapturedAt = baselineCapturedAt;
    }

    public int getBaselineHistoryId() {
        return baselineHistoryId;
    }

    public void setBaselineHistoryId(int baselineHistoryId) {
        this.baselineHistoryId = baselineHistoryId;
    }

    public long getLastTested() {
        return lastTested;
    }

    public void setLastTested(long lastTested) {
        this.lastTested = lastTested;
    }

    public String getLastTestSummary() {
        return lastTestSummary;
    }

    public void setLastTestSummary(String lastTestSummary) {
        this.lastTestSummary = lastTestSummary == null ? "" : lastTestSummary;
    }

    public String getPreviousLastTestSummary() {
        return previousLastTestSummary;
    }

    public void setPreviousLastTestSummary(String previousLastTestSummary) {
        this.previousLastTestSummary = previousLastTestSummary == null ? "" : previousLastTestSummary;
    }

    public Set<String> getPreviousFindings() {
        return previousFindings == null ? Set.of() : Set.copyOf(previousFindings);
    }

    public void setPreviousFindings(Collection<String> findings) {
        this.previousFindings = findings == null ? Set.of() : Set.copyOf(findings);
    }

    public TriageStatus getTriageStatus() {
        return triageStatus == null ? TriageStatus.OPEN : triageStatus;
    }

    public void setTriageStatus(TriageStatus triageStatus) {
        this.triageStatus = triageStatus == null ? TriageStatus.OPEN : triageStatus;
    }

    public String getTriageNote() {
        return triageNote;
    }

    public void setTriageNote(String triageNote) {
        this.triageNote = triageNote == null ? "" : triageNote;
    }

    public Set<String> getFindings() {
        return Set.copyOf(findings);
    }

    public void addFinding(String finding) {
        findings.add(finding);
    }

    /** Replaces the findings with the result of the latest run (stale findings are dropped). */
    public void setFindings(Collection<String> newFindings) {
        findings.clear();
        if (newFindings != null) {
            findings.addAll(newFindings);
        }
    }

    @Override
    public String toString() {
        return method + " " + actionUrl + " [" + vendorName + "]";
    }
}
