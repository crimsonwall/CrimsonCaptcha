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

import com.crimsonwall.crimsoncaptcha.alert.FindingType;
import com.crimsonwall.crimsoncaptcha.catalog.DetectionCatalog;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.config.CaptchaConfig;
import com.crimsonwall.crimsoncaptcha.token.TokenStore;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.model.Model;

/**
 * Headless testing service shared by the work panel, the ZAP API and future automation jobs. Owns
 * run planning, the shared run/host budget, cancellation, engine execution, result storage and
 * alert sinking; the Swing panel is only an observer.
 */
public final class TestingService {

    private static final Logger LOGGER = LogManager.getLogger(TestingService.class);

    /** Raises a finding through whatever alert sink is wired (extension alert helper in ZAP). */
    public interface FindingSink {
        void raise(FindingType type, FormControlRecord record, TestOutcome outcome);
    }

    /** Observer for an asynchronous batch run. */
    public interface BatchListener {
        default void onProgress(int index, int total, FormControlRecord record) {}

        default void onOutcome(FormControlRecord record, TestOutcome outcome) {}

        default void onOutcomeReplaced(
                FormControlRecord record, TestOutcome oldOutcome, TestOutcome newOutcome) {}

        default void onRecordFinished(FormControlRecord record, TestRunResult result) {}

        default void onFinished(RunSummary summary) {}
    }

    /** Immutable summary of a completed batch. */
    public static final class RunSummary {
        private final int recordsCompleted;
        private final int requestsSent;
        private final int totalFindings;
        private final int high;
        private final int medium;
        private final int low;
        private final int newFindings;
        private final int resolvedFindings;
        private final boolean cancelled;
        private final boolean dryRun;

        RunSummary(
                int recordsCompleted,
                int requestsSent,
                int totalFindings,
                int high,
                int medium,
                int low,
                int newFindings,
                int resolvedFindings,
                boolean cancelled,
                boolean dryRun) {
            this.recordsCompleted = recordsCompleted;
            this.requestsSent = requestsSent;
            this.totalFindings = totalFindings;
            this.high = high;
            this.medium = medium;
            this.low = low;
            this.newFindings = newFindings;
            this.resolvedFindings = resolvedFindings;
            this.cancelled = cancelled;
            this.dryRun = dryRun;
        }

        public int getRecordsCompleted() {
            return recordsCompleted;
        }

        public int getRequestsSent() {
            return requestsSent;
        }

        public int getTotalFindings() {
            return totalFindings;
        }

        public int getHigh() {
            return high;
        }

        public int getMedium() {
            return medium;
        }

        public int getLow() {
            return low;
        }

        public int getNewFindings() {
            return newFindings;
        }

        public int getResolvedFindings() {
            return resolvedFindings;
        }

        public boolean isCancelled() {
            return cancelled;
        }

        public boolean isDryRun() {
            return dryRun;
        }
    }

    private final CaptchaConfig config;
    private volatile DetectionCatalog catalog;
    private final TokenStore tokenStore;
    private final CaptchaTestEngine.RequestSender sender;
    private final FindingSink findingSink;
    private final Map<String, TestRunResult> results = new ConcurrentHashMap<>();
    private final ExecutorService executor =
            Executors.newSingleThreadExecutor(
                    r -> {
                        Thread t = new Thread(r, "CrimsonCaptcha-TestRunner");
                        t.setDaemon(true);
                        return t;
                    });
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean cancelRequested = new AtomicBoolean(false);
    private volatile Thread workerThread;
    private volatile RunSummary lastSummary;

    public TestingService(
            CaptchaConfig config,
            DetectionCatalog catalog,
            TokenStore tokenStore,
            CaptchaTestEngine.RequestSender sender,
            FindingSink findingSink) {
        this.config = config;
        this.catalog = catalog;
        this.tokenStore = tokenStore;
        this.sender = sender;
        this.findingSink = findingSink;
    }

    /** Runs a batch asynchronously; returns false when empty or another run is in progress. */
    public boolean startBatch(
            List<FormControlRecord> records,
            EnumSet<TestType> selected,
            RunPolicy policy,
            BatchListener listener) {
        if (records == null || records.isEmpty() || !running.compareAndSet(false, true)) {
            return false;
        }
        cancelRequested.set(false);
        final RunPolicy effective = policy == null ? RunPolicy.fromConfig(config) : policy;
        final List<FormControlRecord> toRun = new ArrayList<>(records);
        final EnumSet<TestType> tests =
                selected == null || selected.isEmpty()
                        ? EnumSet.allOf(TestType.class)
                        : EnumSet.copyOf(selected);
        final BatchListener observer = listener == null ? new BatchListener() {} : listener;
        executor.execute(
                () -> {
                    workerThread = Thread.currentThread();
                    RunBudget budget = effective.newBudget();
                    int completed = 0;
                    int requests = 0;
                    int totalFindings = 0;
                    int high = 0;
                    int medium = 0;
                    int low = 0;
                    int newFindings = 0;
                    int resolvedFindings = 0;
                    boolean cancelled = false;
                    try {
                        int index = 0;
                        for (FormControlRecord record : toRun) {
                            if (cancelRequested.get() || Thread.currentThread().isInterrupted()) {
                                cancelled = true;
                                break;
                            }
                            index++;
                            observer.onProgress(index, toRun.size(), record);
                            String skipReason = blockReason(record, effective);
                            TestRunResult result;
                            if (skipReason != null) {
                                result = skippedResult(record, skipReason, effective.isDryRun());
                                completed++;
                                store(record, result);
                                observer.onRecordFinished(record, result);
                            } else {
                                result = executeRecord(record, tests, budget, observer, effective);
                                for (FindingType finding : result.getFindings()) {
                                    raise(finding, record, findingOutcome(result, finding));
                                    totalFindings++;
                                    if (finding.getDefaultRisk() == Alert.RISK_HIGH) {
                                        high++;
                                    } else if (finding.getDefaultRisk() == Alert.RISK_MEDIUM) {
                                        medium++;
                                    } else {
                                        low++;
                                    }
                                }
                                java.util.Set<String> before =
                                        new java.util.HashSet<>(record.getPreviousFindings());
                                java.util.Set<String> after =
                                        new java.util.HashSet<>(record.getFindings());
                                for (String f : after) {
                                    if (!before.contains(f)) {
                                        newFindings++;
                                    }
                                }
                                for (String f : before) {
                                    if (!after.contains(f)) {
                                        resolvedFindings++;
                                    }
                                }
                                completed++;
                                requests += result.getRequestsSent();
                                if (result.getRequestsSent() > 0) {
                                    results.put(record.getKey(), result);
                                } else {
                                    store(record, result);
                                }
                                observer.onRecordFinished(record, result);
                            }
                        }
                    } catch (RuntimeException e) {
                        LOGGER.warn("Crimson Captcha test batch failed", e);
                    } finally {
                        lastSummary =
                                new RunSummary(
                                        completed,
                                        requests,
                                        totalFindings,
                                        high,
                                        medium,
                                        low,
                                        newFindings,
                                        resolvedFindings,
                                        cancelled,
                                        effective.isDryRun());
                        workerThread = null;
                        running.set(false);
                        try {
                            observer.onFinished(lastSummary);
                        } catch (RuntimeException e) {
                            LOGGER.debug("Batch observer failed", e);
                        }
                    }
                });
        return true;
    }

    /** Gives later runs a reloaded catalog. */
    public void setCatalog(DetectionCatalog catalog) {
        this.catalog = catalog;
    }

    /** Runs one record synchronously (used by callers that manage their own scheduling/tests). */
    public TestRunResult runRecord(FormControlRecord record, EnumSet<TestType> selected) {
        RunPolicy policy = RunPolicy.fromConfig(config);
        RunBudget budget = policy.newBudget();
        String blocked = blockReason(record, policy);
        TestRunResult result;
        if (blocked != null) {
            result = skippedResult(record, blocked, policy.isDryRun());
            store(record, result);
        } else {
            result =
                    executeRecord(
                            record,
                            selected == null ? EnumSet.allOf(TestType.class) : selected,
                            budget,
                            new BatchListener() {},
                            policy);
            for (FindingType finding : result.getFindings()) {
                raise(finding, record, findingOutcome(result, finding));
            }
            if (result.getRequestsSent() > 0) {
                results.put(record.getKey(), result);
            } else {
                store(record, result);
            }
        }
        return result;
    }

    private TestRunResult executeRecord(
            FormControlRecord record,
            EnumSet<TestType> selected,
            RunBudget budget,
            BatchListener observer,
            RunPolicy policy) {
        ResponseComparator comparator = new ResponseComparator(config.compiledStripPatterns());
        CaptchaTestEngine.OutcomeListener engineListener =
                new CaptchaTestEngine.OutcomeListener() {
                    @Override
                    public void onOutcome(TestOutcome outcome) {
                        observer.onOutcome(record, outcome);
                    }

                    @Override
                    public void onOutcomeReplaced(TestOutcome oldOutcome, TestOutcome newOutcome) {
                        observer.onOutcomeReplaced(record, oldOutcome, newOutcome);
                    }
                };
        CaptchaTestEngine engine =
                new CaptchaTestEngine(
                        config,
                        catalog,
                        tokenStore,
                        sender,
                        comparator,
                        () -> cancelRequested.get() || Thread.currentThread().isInterrupted(),
                        engineListener);
        engine.setRunBudget(budget);
        engine.setUrlGate(
                url ->
                        policy.isRequireScope() && !scopeCheck.test(url)
                                ? "target is out of scope"
                                : null);
        return engine.run(record, selected);
    }

    private void raise(FindingType finding, FormControlRecord record, TestOutcome outcome) {
        if (findingSink == null) {
            return;
        }
        try {
            findingSink.raise(finding, record, outcome);
        } catch (RuntimeException e) {
            LOGGER.warn("Failed to raise Crimson Captcha finding", e);
        }
    }

    private String blockReason(FormControlRecord record, RunPolicy policy) {
        if (policy.isDryRun()) {
            return "dry run: planned up to "
                    + config.getMaxRequestsPerAction()
                    + " request(s) for "
                    + record.getActionUrl();
        }
        String hostReason = policy.hostBlockReason(record.getHost());
        if (hostReason != null) {
            return hostReason;
        }
        if (policy.isRequireScope() && !scopeCheck.test(record.getActionUrl())) {
            return "target is out of scope (run policy requires in-scope targets)";
        }
        return null;
    }

    /** The scope check. A test replaces it, because it has no ZAP session. */
    java.util.function.Predicate<String> scopeCheck = TestingService::inScope;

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

    // A skipped or dry run must not replace the evidence of an earlier run.
    // A stored result without requests holds no evidence, so replace it.
    void store(FormControlRecord record, TestRunResult result) {
        results.merge(
                record.getKey(),
                result,
                (old, latest) -> old.getRequestsSent() == 0 ? latest : old);
    }

    private static TestRunResult skippedResult(
            FormControlRecord record, String reason, boolean dryRun) {
        TestOutcome outcome =
                TestOutcome.restore(
                        TestType.TOKEN_ABSENT,
                        "",
                        "",
                        "",
                        null,
                        null,
                        "",
                        true,
                        reason,
                        "",
                        "");
        TestRunResult result = TestRunResult.restore(record.getKey(), List.of(outcome), 0, false);
        if (!dryRun) {
            record.setLastTested(System.currentTimeMillis());
            record.setLastTestSummary(result.summary());
        }
        return result;
    }

    private static TestOutcome findingOutcome(TestRunResult result, FindingType finding) {
        for (TestOutcome o : result.getOutcomes()) {
            if (o.getFinding() == finding) {
                return o;
            }
        }
        return null;
    }

    public boolean isRunning() {
        return running.get();
    }

    /** Requests cancellation and interrupts pacing sleeps. */
    public void cancel() {
        cancelRequested.set(true);
        Thread t = workerThread;
        if (t != null) {
            t.interrupt();
        }
    }

    public TestRunResult getResult(String key) {
        return results.get(key);
    }

    public void removeResult(String key) {
        if (key != null) {
            results.remove(key);
        }
    }

    public Map<String, TestRunResult> snapshotResults() {
        return new ConcurrentHashMap<>(results);
    }

    public void restoreResults(Map<String, TestRunResult> restored) {
        results.clear();
        if (restored != null) {
            results.putAll(restored);
        }
    }

    public void clearResults() {
        results.clear();
    }

    public RunSummary getLastSummary() {
        return lastSummary;
    }

    /** Stops the executor (extension unload). */
    public void shutdown() {
        cancel();
        executor.shutdownNow();
    }
}
