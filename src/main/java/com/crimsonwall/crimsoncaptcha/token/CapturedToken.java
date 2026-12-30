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
package com.crimsonwall.crimsoncaptcha.token;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A genuine response token observed in a proxied request. CrimsonCaptcha never solves
 * challenges; the REPLAY / CROSS-CONTEXT / STALE tests reuse tokens the user's own browser
 * already produced.
 *
 * <p>Multi-field tokens (e.g. GeeTest's challenge/validate/seccode triple or v4 quadruple) are
 * stored as one coherent set of field values so replay probes never mix values from different
 * submissions.
 */
public final class CapturedToken {

    private final String value;
    private final String formKey;
    private final long timestamp;
    private final int historyId;
    private final Map<String, String> fieldValues;

    public CapturedToken(String value, String formKey, long timestamp, int historyId) {
        this(value, formKey, timestamp, historyId, Map.of());
    }

    public CapturedToken(
            String value,
            String formKey,
            long timestamp,
            int historyId,
            Map<String, String> fieldValues) {
        this.value = value;
        this.formKey = formKey;
        this.timestamp = timestamp;
        this.historyId = historyId;
        this.fieldValues =
                fieldValues == null
                        ? Map.of()
                        : Collections.unmodifiableMap(new LinkedHashMap<>(fieldValues));
    }

    public String getValue() {
        return value;
    }

    public String getFormKey() {
        return formKey;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public int getHistoryId() {
        return historyId;
    }

    /** All field values captured from the same submission (empty for single/header tokens). */
    public Map<String, String> getFieldValues() {
        return fieldValues;
    }

    public long ageMs() {
        return System.currentTimeMillis() - timestamp;
    }
}
