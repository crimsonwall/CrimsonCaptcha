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

import org.parosproxy.paros.core.scanner.Alert;

/**
 * The control gaps CrimsonCaptcha reports. One entry per gap type so findings map cleanly to
 * report items; name/description/solution come from the messages bundle.
 */
public enum FindingType {
    TEST_KEY(Alert.RISK_MEDIUM, Alert.CONFIDENCE_HIGH, false),
    CLIENT_ONLY_ENFORCEMENT(Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH, true),
    VERIFICATION_GAP(Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH, true),
    TOKEN_REUSE_ACCEPTED(Alert.RISK_MEDIUM, Alert.CONFIDENCE_HIGH, true),
    CONTEXT_BINDING_GAP(Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM, true),
    STALE_TOKEN_ACCEPTED(Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM, true),
    BRANCH_GAP(Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM, true),
    DECORATIVE_HONEYPOT(Alert.RISK_LOW, Alert.CONFIDENCE_HIGH, true),
    VERB_GUARD_GAP(Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH, true),
    TOKEN_FAMILY_GAP(Alert.RISK_HIGH, Alert.CONFIDENCE_MEDIUM, true),
    CROSS_SESSION_TOKEN_ACCEPTED(Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM, true),
    DECORATIVE_TIME_TRAP(Alert.RISK_LOW, Alert.CONFIDENCE_HIGH, true);

    /** Passive scanner plugin ID (raises TEST_KEY alerts). */
    public static final int PASSIVE_PLUGIN_ID = 60300;

    /** Active scanner plugin ID (raises every active-enforcement finding). */
    public static final int ACTIVE_PLUGIN_ID = 60310;

    private final int defaultRisk;
    private final int defaultConfidence;
    private final boolean activeFinding;

    FindingType(int defaultRisk, int defaultConfidence, boolean activeFinding) {
        this.defaultRisk = defaultRisk;
        this.defaultConfidence = defaultConfidence;
        this.activeFinding = activeFinding;
    }

    /** Registered ZAP plugin ID under which alerts for this finding type are raised. */
    public int pluginId() {
        return activeFinding ? ACTIVE_PLUGIN_ID : PASSIVE_PLUGIN_ID;
    }

    /**
     * Stable alert reference distinguishing finding types within a plugin. ZAP's {@code Alert(int)}
     * constructor takes the plugin ID, not the alert ID, so the alert reference is set explicitly.
     */
    public String alertRef() {
        return pluginId() + "-" + keySuffix();
    }

    public int getDefaultRisk() {
        return defaultRisk;
    }

    public int getDefaultConfidence() {
        return defaultConfidence;
    }

    /** Whether this finding comes from the active test engine (rather than passive detection). */
    public boolean isActiveFinding() {
        return activeFinding;
    }

    /** Message-bundle key suffix for this finding. */
    public String keySuffix() {
        return name().toLowerCase().replace('_', '-');
    }
}
