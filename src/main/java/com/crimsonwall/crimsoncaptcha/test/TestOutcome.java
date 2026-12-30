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
import com.crimsonwall.crimsoncaptcha.test.ResponseComparator.Verdict;

/** Result of a single probe: what was sent, what came back, and the oracle's verdict. */
public final class TestOutcome {

    private static final int MAX_SNIPPET = 8192;

    private final TestType testType;
    private final String label;
    private final String requestSummary;
    private final String responseSummary;
    private final Verdict verdict;
    private final FindingType finding;
    private final String note;
    private final boolean skipped;
    private final String skipReason;
    private final String requestBodySnippet;
    private final String responseBodySnippet;
    private final String requestHeaders;
    private final String responseHeaders;

    private TestOutcome(
            TestType testType,
            String label,
            String requestSummary,
            String responseSummary,
            Verdict verdict,
            FindingType finding,
            String note,
            boolean skipped,
            String skipReason,
            String requestBodySnippet,
            String responseBodySnippet,
            String requestHeaders,
            String responseHeaders) {
        this.testType = testType;
        this.label = label;
        this.requestSummary = requestSummary;
        this.responseSummary = responseSummary;
        this.verdict = verdict;
        this.finding = finding;
        this.note = note == null ? "" : note;
        this.skipped = skipped;
        this.skipReason = skipReason == null ? "" : skipReason;
        this.requestBodySnippet = snippet(requestBodySnippet);
        this.responseBodySnippet = snippet(responseBodySnippet);
        this.requestHeaders = snippet(requestHeaders);
        this.responseHeaders = snippet(responseHeaders);
    }

    static TestOutcome skipped(TestType type, String reason) {
        return new TestOutcome(
                type, type.keySuffix(), "", "", null, null, "", true, reason, "", "", "", "");
    }

    /** Returns a copy of this outcome carrying a finding and note (used for post-hoc verdicts). */
    public TestOutcome withFinding(FindingType newFinding, String newNote) {
        return new TestOutcome(
                testType,
                label,
                requestSummary,
                responseSummary,
                verdict,
                newFinding,
                newNote == null || newNote.isEmpty() ? note : newNote,
                skipped,
                skipReason,
                requestBodySnippet,
                responseBodySnippet,
                requestHeaders,
                responseHeaders);
    }

    /** Rebuilds an outcome loaded from session persistence. */
    public static TestOutcome restore(
            TestType testType,
            String label,
            String requestSummary,
            String responseSummary,
            Verdict verdict,
            FindingType finding,
            String note,
            boolean skipped,
            String skipReason,
            String requestBodySnippet,
            String responseBodySnippet) {
        return restore(
                testType,
                label,
                requestSummary,
                responseSummary,
                verdict,
                finding,
                note,
                skipped,
                skipReason,
                requestBodySnippet,
                responseBodySnippet,
                "",
                "");
    }

    /** Rebuilds an outcome including raw request/response headers (session persistence). */
    public static TestOutcome restore(
            TestType testType,
            String label,
            String requestSummary,
            String responseSummary,
            Verdict verdict,
            FindingType finding,
            String note,
            boolean skipped,
            String skipReason,
            String requestBodySnippet,
            String responseBodySnippet,
            String requestHeaders,
            String responseHeaders) {
        return new TestOutcome(
                testType,
                label == null ? "" : label,
                requestSummary == null ? "" : requestSummary,
                responseSummary == null ? "" : responseSummary,
                verdict,
                finding,
                note,
                skipped,
                skipReason,
                requestBodySnippet,
                responseBodySnippet,
                requestHeaders == null ? "" : requestHeaders,
                responseHeaders == null ? "" : responseHeaders);
    }

    static TestOutcome ran(
            TestType type,
            String label,
            String requestSummary,
            String responseSummary,
            Verdict verdict,
            FindingType finding,
            String note,
            String requestBodySnippet,
            String responseBodySnippet,
            String requestHeaders,
            String responseHeaders) {
        return new TestOutcome(
                type,
                label,
                requestSummary,
                responseSummary,
                verdict,
                finding,
                note,
                false,
                "",
                requestBodySnippet,
                responseBodySnippet,
                requestHeaders,
                responseHeaders);
    }

    private static String snippet(String body) {
        if (body == null) {
            return "";
        }
        return body.length() > MAX_SNIPPET ? body.substring(0, MAX_SNIPPET) : body;
    }

    public TestType getTestType() {
        return testType;
    }

    public String getLabel() {
        return label;
    }

    public String getRequestSummary() {
        return requestSummary;
    }

    public String getResponseSummary() {
        return responseSummary;
    }

    public Verdict getVerdict() {
        return verdict;
    }

    public FindingType getFinding() {
        return finding;
    }

    public String getNote() {
        return note;
    }

    public boolean isSkipped() {
        return skipped;
    }

    public String getSkipReason() {
        return skipReason;
    }

    public String getRequestBodySnippet() {
        return requestBodySnippet;
    }

    public String getResponseBodySnippet() {
        return responseBodySnippet;
    }

    public String getRequestHeaders() {
        return requestHeaders;
    }

    public String getResponseHeaders() {
        return responseHeaders;
    }

    @Override
    public String toString() {
        if (skipped) {
            return testType + ": skipped (" + skipReason + ")";
        }
        return testType + ": " + verdict + (finding != null ? " -> " + finding : "");
    }
}
