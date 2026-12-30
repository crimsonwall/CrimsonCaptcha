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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsoncaptcha.ExtensionCrimsonCaptcha;
import java.util.Locale;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.I18N;
import org.zaproxy.addon.automation.AutomationJob;
import org.zaproxy.addon.automation.AutomationProgress;

class CrimsonCaptchaAutomationJobTest {

    @Test
    void exposesJobMetadataAndTemplates() {
        CrimsonCaptchaAutomationJob job =
                new CrimsonCaptchaAutomationJob(new ExtensionCrimsonCaptcha());
        assertEquals("crimsoncaptcha", job.getType());
        assertEquals(AutomationJob.Order.AFTER_EXPLORE, job.getOrder());
        assertTrue(job.getTemplateDataMin().contains("type: crimsoncaptcha"));
        assertTrue(job.getTemplateDataMax().contains("requireHappyBaseline: true"));
        assertTrue(job.supportsAlertTests());
        assertEquals(CrimsonCaptchaJobResultData.KEY, job.getKeyAlertTestsResultData());
        assertTrue(job.getJobResultData().stream()
                .anyMatch(d -> CrimsonCaptchaJobResultData.KEY.equals(d.getKey())));
    }

    @Test
    void verifyParametersAcceptsValidAndRejectsInvalidPreset() {
        if (Constant.messages == null) {
            Constant.messages = new I18N(Locale.ENGLISH);
        }
        CrimsonCaptchaAutomationJob job =
                new CrimsonCaptchaAutomationJob(new ExtensionCrimsonCaptcha());
        job.setJobData(
                Map.of(
                        "parameters",
                        Map.of(
                                "preset", "QUICK",
                                "inScopeOnly", true,
                                "dryRun", true,
                                "requireHappyBaseline", false)));
        AutomationProgress ok = new AutomationProgress();
        job.verifyParameters(ok);
        assertFalse(ok.hasErrors(), () -> ok.getErrors().toString());
        assertEquals("QUICK", job.getParameters().getPreset());
        assertTrue(job.getParameters().getDryRun());

        CrimsonCaptchaAutomationJob bad =
                new CrimsonCaptchaAutomationJob(new ExtensionCrimsonCaptcha());
        bad.setJobData(Map.of("parameters", Map.of("preset", "NOT_A_PRESET")));
        AutomationProgress progress = new AutomationProgress();
        bad.verifyParameters(progress);
        assertTrue(progress.hasErrors());
    }
}
