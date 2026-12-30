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
import java.util.EnumSet;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** Result of a full test run against one catalogued form. */
public final class TestRunResult {

    private final String formKey;
    private final long timestamp;
    private final List<TestOutcome> outcomes = new CopyOnWriteArrayList<>();
    private final EnumSet<FindingType> findings = EnumSet.noneOf(FindingType.class);
    private int requestsSent;
    private boolean volumeCapped;

    public TestRunResult(String formKey) {
        this.formKey = formKey;
        this.timestamp = System.currentTimeMillis();
    }

    public String getFormKey() {
        return formKey;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public List<TestOutcome> getOutcomes() {
        return outcomes;
    }

    void addOutcome(TestOutcome outcome) {
        outcomes.add(outcome);
        if (outcome.getFinding() != null) {
            findings.add(outcome.getFinding());
        }
    }

    /** Replaces an outcome in place (e.g. to attach a finding discovered after comparison). */
    void replaceOutcome(TestOutcome oldOutcome, TestOutcome replacement) {
        int index = outcomes.indexOf(oldOutcome);
        if (index < 0) {
            addOutcome(replacement);
            return;
        }
        outcomes.set(index, replacement);
        if (replacement.getFinding() != null) {
            findings.add(replacement.getFinding());
        }
        recomputeFindings();
    }

    private void recomputeFindings() {
        findings.clear();
        for (TestOutcome o : outcomes) {
            if (o.getFinding() != null) {
                findings.add(o.getFinding());
            }
        }
    }

    /** Rebuilds a run result loaded from session persistence. */
    public static TestRunResult restore(
            String formKey,
            List<TestOutcome> restoredOutcomes,
            int restoredRequestsSent,
            boolean restoredVolumeCapped) {
        TestRunResult result = new TestRunResult(formKey);
        if (restoredOutcomes != null) {
            for (TestOutcome outcome : restoredOutcomes) {
                result.outcomes.add(outcome);
                if (outcome.getFinding() != null) {
                    result.findings.add(outcome.getFinding());
                }
            }
        }
        result.requestsSent = Math.max(0, restoredRequestsSent);
        result.volumeCapped = restoredVolumeCapped;
        return result;
    }

    public EnumSet<FindingType> getFindings() {
        return EnumSet.copyOf(findings);
    }

    public int getRequestsSent() {
        return requestsSent;
    }

    void incrementRequests() {
        requestsSent++;
    }

    public boolean isVolumeCapped() {
        return volumeCapped;
    }

    void markVolumeCapped() {
        this.volumeCapped = true;
    }

    /** One-line summary for the catalog table. */
    public String summary() {
        if (!findings.isEmpty()) {
            StringBuilder sb = new StringBuilder(requestsSent + " req: ");
            boolean first = true;
            for (FindingType f : findings) {
                if (!first) {
                    sb.append(", ");
                }
                first = false;
                sb.append(f.name());
            }
            return sb.toString();
        }
        if (requestsSent == 0) {
            String skipReason = "";
            for (TestOutcome o : outcomes) {
                if (o.isSkipped() && !o.getSkipReason().isEmpty()) {
                    skipReason = o.getSkipReason();
                    break;
                }
            }
            return "skipped" + (skipReason.isEmpty() ? "" : ": " + skipReason);
        }
        return requestsSent + " req, no gap found" + (volumeCapped ? " (volume-capped)" : "");
    }
}
