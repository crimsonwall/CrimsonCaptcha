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
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.test.RunPolicy;
import com.crimsonwall.crimsoncaptcha.test.TestPreset;
import com.crimsonwall.crimsoncaptcha.test.TestingService;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.model.Model;
import org.zaproxy.addon.automation.AutomationData;
import org.zaproxy.addon.automation.AutomationEnvironment;
import org.zaproxy.addon.automation.AutomationJob;
import org.zaproxy.addon.automation.AutomationJobException;
import org.zaproxy.addon.automation.AutomationProgress;
import org.zaproxy.addon.automation.jobs.JobData;
import org.zaproxy.addon.automation.jobs.JobUtils;

/**
 * Automation Framework job that runs CrimsonCaptcha enforcement probes against catalogued
 * controls headlessly.
 *
 * <pre>
 * - type: crimsoncaptcha
 *   parameters:
 *     preset: FULL
 *     inScopeOnly: true
 *     requireHappyBaseline: true
 * </pre>
 */
public class CrimsonCaptchaAutomationJob extends AutomationJob {

    public static final String JOB_NAME = "crimsoncaptcha";

    private final ExtensionCrimsonCaptcha extension;
    private final Parameters parameters = new Parameters();
    private final Data data;

    public CrimsonCaptchaAutomationJob(ExtensionCrimsonCaptcha extension) {
        this.extension = extension;
        this.data = new Data(this, parameters);
    }

    @Override
    public AutomationJob newJob() throws AutomationJobException {
        return new CrimsonCaptchaAutomationJob(extension);
    }

    @Override
    public String getTemplateDataMin() {
        return "- type: " + JOB_NAME + "\n"
                + "  parameters:\n"
                + "    preset: FULL\n"
                + "    inScopeOnly: true\n"
                + "    requireHappyBaseline: true\n";
    }

    @Override
    public String getTemplateDataMax() {
        return "- type: " + JOB_NAME + "\n"
                + "  name: \"\"\n"
                + "  parameters:\n"
                + "    key: \"\"\n"
                + "    host: \"\"\n"
                + "    preset: FULL\n"
                + "    inScopeOnly: true\n"
                + "    dryRun: false\n"
                + "    requireHappyBaseline: true\n";
    }

    @Override
    public void verifyParameters(AutomationProgress progress) {
        Map<?, ?> jobData = getJobData();
        if (jobData == null) {
            return;
        }
        Object rawParameters = jobData.get("parameters");
        if (rawParameters instanceof Map<?, ?> map) {
            JobUtils.applyParamsToObject(map, parameters, getName(), null, progress);
        }
        if (parameters.getPreset() != null && parsePreset(parameters.getPreset(), null) == null) {
            progress.error(
                    "Invalid preset: "
                            + parameters.getPreset()
                            + " (expected QUICK, TOKEN_LIFECYCLE or FULL)");
        }
    }

    @Override
    public void applyParameters(AutomationProgress progress) {
        verifyParameters(progress);
    }

    @Override
    public void runJob(AutomationEnvironment env, AutomationProgress progress) {
        if (extension == null) {
            progress.error("Crimson Captcha extension is not loaded");
            return;
        }
        TestingService service = extension.getTestingService();
        if (service.isRunning()) {
            progress.error("A Crimson Captcha test run is already in progress");
            return;
        }
        TestPreset preset = parsePreset(parameters.getPreset(), progress);
        if (preset == null) {
            return;
        }
        boolean inScopeOnly = parameters.getInScopeOnly() == null || parameters.getInScopeOnly();
        boolean dryRun = Boolean.TRUE.equals(parameters.getDryRun());
        boolean requireBaseline =
                parameters.getRequireHappyBaseline() == null || parameters.getRequireHappyBaseline();

        List<FormControlRecord> candidates = new ArrayList<>();
        String key = parameters.getKey();
        String host = parameters.getHost();
        if (key != null && !key.isBlank()) {
            FormControlRecord r = extension.getControlStore().get(key.trim());
            if (r == null) {
                progress.error("No catalogued control with key: " + key);
                return;
            }
            candidates.add(r);
        } else if (host != null && !host.isBlank()) {
            candidates.addAll(extension.getControlStore().byHost(host.trim()));
        } else {
            candidates.addAll(extension.getControlStore().all());
        }

        List<FormControlRecord> toRun = new ArrayList<>();
        for (FormControlRecord record : candidates) {
            if (inScopeOnly && !inScope(record.getActionUrl())) {
                progress.info("Skipping out-of-scope control: " + record.getActionUrl());
                continue;
            }
            if (requireBaseline && record.getHappyFingerprint() == null) {
                progress.info(
                        "Skipping control without a happy baseline: " + record.getActionUrl());
                continue;
            }
            toRun.add(record);
        }
        if (toRun.isEmpty()) {
            progress.warn("No eligible Crimson Captcha controls to test");
            return;
        }

        RunPolicy policy =
                RunPolicy.fromConfig(extension.getCaptchaConfig())
                        .withRequireScope(inScopeOnly)
                        .withDryRun(dryRun);
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<TestingService.RunSummary> summaryRef = new AtomicReference<>();
        boolean started =
                service.startBatch(
                        toRun,
                        preset.tests(),
                        policy,
                        new TestingService.BatchListener() {
                            @Override
                            public void onFinished(TestingService.RunSummary summary) {
                                summaryRef.set(summary);
                                latch.countDown();
                            }
                        });
        if (!started) {
            progress.error("Crimson Captcha run could not start (another run is active)");
            return;
        }
        try {
            while (!latch.await(500, TimeUnit.MILLISECONDS)) {
                if (Thread.currentThread().isInterrupted()) {
                    service.cancel();
                }
            }
        } catch (InterruptedException e) {
            service.cancel();
            Thread.currentThread().interrupt();
            progress.warn("Crimson Captcha run interrupted; cancellation requested");
        }
        TestingService.RunSummary summary = summaryRef.get();
        if (summary != null) {
            progress.info(
                    "Crimson Captcha: "
                            + summary.getRecordsCompleted()
                            + " control(s), "
                            + summary.getRequestsSent()
                            + " request(s), "
                            + summary.getTotalFindings()
                            + " finding(s) ("
                            + summary.getHigh()
                            + " High, "
                            + summary.getMedium()
                            + " Medium, "
                            + summary.getLow()
                            + " Low)"
                            + (summary.isDryRun() ? " [dry-run]" : "")
                            + (summary.isCancelled() ? " [cancelled]" : ""));
        }
        progress.addJobResultData(new CrimsonCaptchaJobResultData(extension));
        extension.saveSessionStateSoon();
    }

    private static TestPreset parsePreset(String raw, AutomationProgress progress) {
        if (raw == null || raw.isBlank()) {
            return TestPreset.FULL;
        }
        try {
            return TestPreset.valueOf(raw.trim().toUpperCase(Locale.ROOT).replace('-', '_'));
        } catch (IllegalArgumentException e) {
            if (progress != null) {
                progress.error("Invalid preset: " + raw);
            }
            return null;
        }
    }

    private static boolean inScope(String url) {
        try {
            if (Control.getSingleton() == null) {
                return true;
            }
            return Model.getSingleton().getSession().isInScope(url);
        } catch (RuntimeException e) {
            return false;
        }
    }

    @Override
    public String getType() {
        return JOB_NAME;
    }

    @Override
    public Order getOrder() {
        return Order.AFTER_EXPLORE;
    }

    @Override
    public Object getParamMethodObject() {
        return null;
    }

    @Override
    public String getParamMethodName() {
        return null;
    }

    @Override
    public String getSummary() {
        return "Crimson Captcha enforcement verification";
    }

    @Override
    public Data getData() {
        return data;
    }

    @Override
    public Parameters getParameters() {
        return parameters;
    }

    @Override
    public List<org.zaproxy.addon.automation.JobResultData> getJobResultData() {
        return List.of(new CrimsonCaptchaJobResultData(extension));
    }

    @Override
    public boolean supportsAlertTests() {
        return true;
    }

    @Override
    public String getKeyAlertTestsResultData() {
        return CrimsonCaptchaJobResultData.KEY;
    }

    /** Job data. */
    public static class Data extends JobData {
        private final Parameters parameters;

        public Data(AutomationJob job, Parameters parameters) {
            super(job);
            this.parameters = parameters;
        }

        public Parameters getParameters() {
            return parameters;
        }
    }

    /** Job parameters; null means use the job/default value. */
    public static class Parameters extends AutomationData {
        private String key;
        private String host;
        private String preset;
        private Boolean inScopeOnly;
        private Boolean dryRun;
        private Boolean requireHappyBaseline;

        public String getKey() {
            return key;
        }

        public void setKey(String key) {
            this.key = key;
        }

        public String getHost() {
            return host;
        }

        public void setHost(String host) {
            this.host = host;
        }

        public String getPreset() {
            return preset;
        }

        public void setPreset(String preset) {
            this.preset = preset;
        }

        public Boolean getInScopeOnly() {
            return inScopeOnly;
        }

        public void setInScopeOnly(Boolean inScopeOnly) {
            this.inScopeOnly = inScopeOnly;
        }

        public Boolean getDryRun() {
            return dryRun;
        }

        public void setDryRun(Boolean dryRun) {
            this.dryRun = dryRun;
        }

        public Boolean getRequireHappyBaseline() {
            return requireHappyBaseline;
        }

        public void setRequireHappyBaseline(Boolean requireHappyBaseline) {
            this.requireHappyBaseline = requireHappyBaseline;
        }
    }
}
