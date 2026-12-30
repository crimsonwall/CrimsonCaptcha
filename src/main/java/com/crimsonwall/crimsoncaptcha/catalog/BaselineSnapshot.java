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

/** Metadata for one adopted happy-path baseline, kept so re-captures are traceable. */
public final class BaselineSnapshot {

    private final FormControlRecord.BaselineSource source;
    private final long capturedAt;
    private final int historyId;
    private final int statusClass;
    private final ResponseFingerprint.RedirectClass redirect;
    private final String bodyHash;
    private final boolean challengeMarkers;
    private final String contentType;

    public BaselineSnapshot(
            FormControlRecord.BaselineSource source,
            long capturedAt,
            int historyId,
            ResponseFingerprint fingerprint) {
        this.source = source == null ? FormControlRecord.BaselineSource.AUTO : source;
        this.capturedAt = capturedAt;
        this.historyId = historyId;
        this.statusClass = fingerprint == null ? 0 : fingerprint.getStatusClass();
        this.redirect =
                fingerprint == null
                        ? ResponseFingerprint.RedirectClass.NONE
                        : fingerprint.getRedirect();
        this.bodyHash = fingerprint == null ? "" : fingerprint.getBodyHash();
        this.challengeMarkers = fingerprint != null && fingerprint.hasChallengeMarkers();
        this.contentType = fingerprint == null ? "" : fingerprint.getContentType();
    }

    public FormControlRecord.BaselineSource getSource() {
        return source;
    }

    public long getCapturedAt() {
        return capturedAt;
    }

    public int getHistoryId() {
        return historyId;
    }

    public int getStatusClass() {
        return statusClass;
    }

    public ResponseFingerprint.RedirectClass getRedirect() {
        return redirect;
    }

    public String getBodyHash() {
        return bodyHash;
    }

    public boolean hasChallengeMarkers() {
        return challengeMarkers;
    }

    public String getContentType() {
        return contentType;
    }
}
