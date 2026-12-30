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
package com.crimsonwall.crimsoncaptcha.af;

import com.crimsonwall.crimsoncaptcha.ExtensionCrimsonCaptcha;
import com.crimsonwall.crimsoncaptcha.alert.FindingType;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.zaproxy.addon.automation.JobResultData;

/**
 * Report/alert-test data exposed by the Automation Framework job under key
 * {@code crimsonCaptchaData}. Alert tests can match the standard CrimsonCaptcha alerts raised by
 * the job (plugin 60310, per-type alertRef) because they are rebuilt from catalogued findings.
 */
public final class CrimsonCaptchaJobResultData extends JobResultData {

    public static final String KEY = "crimsonCaptchaData";

    private final transient ExtensionCrimsonCaptcha extension;

    public CrimsonCaptchaJobResultData(ExtensionCrimsonCaptcha extension) {
        super(CrimsonCaptchaAutomationJob.JOB_NAME);
        this.extension = extension;
    }

    @Override
    public String getKey() {
        return KEY;
    }

    @Override
    public Alert getAlertData(int alertId) {
        for (Alert alert : getAllAlertData()) {
            if (alert.getAlertId() == alertId || alert.getPluginId() == alertId) {
                return alert;
            }
        }
        return null;
    }

    @Override
    public Collection<Alert> getAllAlertData() {
        List<Alert> alerts = new ArrayList<>();
        if (extension == null) {
            return alerts;
        }
        try {
            for (FormControlRecord record : extension.getControlStore().all()) {
                for (String findingName : record.getFindings()) {
                    FindingType type;
                    try {
                        type = FindingType.valueOf(findingName);
                    } catch (IllegalArgumentException e) {
                        continue;
                    }
                    String prefix = "crimsoncaptcha.finding." + type.keySuffix();
                    Alert alert = new Alert(type.pluginId());
                    alert.setAlertRef(type.alertRef());
                    alert.setName(safeMessage(prefix + ".name", type.name()));
                    alert.setRisk(type.getDefaultRisk());
                    alert.setConfidence(type.getDefaultConfidence());
                    alert.setDescription(
                            safeMessage(prefix + ".desc", type.name()) + "\n\nGuarded action: "
                                    + record.getMethod()
                                    + " "
                                    + record.getActionUrl());
                    alert.setSolution(safeMessage(prefix + ".sol", ""));
                    alert.setReference("https://github.com/crimsonwall/crimsoncaptcha");
                    alert.setCweId(693);
                    alert.setUri(record.getActionUrl());
                    alert.setEvidence(record.getEvidence());
                    if (record.getSourceHistoryId() > 0) {
                        alert.setSourceHistoryId(record.getSourceHistoryId());
                    }
                    alerts.add(alert);
                }
            }
        } catch (RuntimeException e) {
            // Keep partial results if ZAP resources are unavailable (e.g. unit tests).
        }
        return alerts;
    }

    private static String safeMessage(String key, String fallback) {
        try {
            if (Constant.messages != null && Constant.messages.containsKey(key)) {
                return Constant.messages.getString(key);
            }
        } catch (RuntimeException ignored) {
            // Fall through.
        }
        return fallback;
    }
}
