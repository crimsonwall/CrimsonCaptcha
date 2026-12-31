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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsoncaptcha.alert.FindingType;
import com.crimsonwall.crimsoncaptcha.catalog.ControlFamily;
import com.crimsonwall.crimsoncaptcha.catalog.DetectionCatalog;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.catalog.TriageStatus;
import com.crimsonwall.crimsoncaptcha.config.CaptchaConfig;
import com.crimsonwall.crimsoncaptcha.token.CapturedToken;
import com.crimsonwall.crimsoncaptcha.token.TokenStore;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;

/** Regression tests for the second review. No test opens a network connection. */
class SecondReviewTest {

    private static final String ACTION = "https://auth.crimsonwall.com/login";
    private static final String TOKEN = "g-recaptcha-response";

    private final ResponseComparator comparator = new ResponseComparator(List.of());
    private final CaptchaConfig config = new CaptchaConfig();
    private final TokenStore tokens = new TokenStore(3);

    SecondReviewTest() {
        config.setPaceMillis(0);
        config.setMaxRequestsPerAction(15);
    }

    private static FormControlRecord record(String body) throws Exception {
        FormControlRecord record =
                new FormControlRecord(
                        "POST|" + ACTION,
                        "auth.crimsonwall.com",
                        ACTION,
                        "POST",
                        ControlFamily.VENDOR_CHALLENGE);
        record.setVendorId("recaptcha-v2");
        record.setTokenField(TOKEN);
        HttpMessage template =
                new HttpMessage(
                        new HttpRequestHeader(
                                "POST " + ACTION + " HTTP/1.1\r\nHost: auth.crimsonwall.com\r\n"
                                        + "Content-Type: application/x-www-form-urlencoded"));
        template.getRequestBody().setBody(body);
        record.setRequestTemplate(template);
        return record;
    }

    private static void reply(HttpMessage msg, String head, String body) throws Exception {
        msg.setResponseHeader(
                new HttpResponseHeader("HTTP/1.1 " + head + "\r\nContent-Type: text/html\r\n"));
        msg.getResponseBody().setBody(body);
    }

    private static HttpMessage response(String body) throws Exception {
        HttpMessage msg = new HttpMessage(new HttpRequestHeader("POST " + ACTION + " HTTP/1.1"));
        reply(msg, "200 X", body);
        return msg;
    }

    private void manualBaseline(FormControlRecord record, String body) throws Exception {
        record.recordBaseline(
                comparator.fingerprint(response(body)),
                FormControlRecord.BaselineSource.MANUAL,
                1L,
                0);
    }

    private TestRunResult run(
            FormControlRecord record,
            EnumSet<TestType> tests,
            CaptchaTestEngine.RequestSender sender) {
        return new CaptchaTestEngine(
                        config,
                        DetectionCatalog.loadDefault(),
                        tokens,
                        sender,
                        comparator)
                .run(record, tests);
    }

    @Test
    void theSameFormShownAgainIsDetected() throws Exception {
        FormControlRecord record = record(TOKEN + "=CW-tok");
        String widget = "<div class=\"g-recaptcha\"></div>";
        assertTrue(
                BaselineHeuristics.showsFormAgain(
                        response("<form method=post action=\"/login\">" + widget + "</form>"),
                        record));
        assertTrue(
                BaselineHeuristics.showsFormAgain(
                        response("<form method=post>" + widget + "</form>"), record));
        assertTrue(
                BaselineHeuristics.showsFormAgain(
                        response(
                                "<form method=post action=/retry><p><textarea name=\""
                                        + TOKEN
                                        + "\"></textarea></p></form>"),
                        record));
        assertFalse(
                BaselineHeuristics.showsFormAgain(
                        response("<form method=get action=/search></form><p>Welcome</p>"),
                        record));
    }

    @Test
    void validationTextIsAFailureSign() throws Exception {
        for (String body : new String[] {"Email already registered.", "Please prove you are human"}) {
            HttpMessage page = response(body);
            assertFalse(
                    BaselineHeuristics.looksSuccessful(page, comparator.fingerprint(page)), body);
        }
    }

    @Test
    void aShortIdentityInFixedTextIsNotABranchGap() throws Exception {
        // The page text holds the known identity. The reply is constant.
        TestRunResult result =
                run(
                        record("username=admin&" + TOKEN + "=CW-tok"),
                        EnumSet.of(TestType.BRANCH_KNOWN, TestType.BRANCH_RANDOM),
                        msg -> reply(msg, "200 X", "No result. Contact the admin."));
        assertFalse(result.getFindings().contains(FindingType.BRANCH_GAP));
        // A value inside another word is not an echo.
        assertEquals(
                comparator.fingerprint(response("Administrators"), "admin"),
                comparator.fingerprint(response("Administrators")));
    }

    @Test
    void aThrottledAbsentProbeIsNotTheKnownResponse() throws Exception {
        config.setStopOnRateLimit(false);
        List<String> sent = new ArrayList<>();
        TestRunResult result =
                run(
                        record("username=crimson-user&" + TOKEN + "=CW-tok"),
                        EnumSet.of(TestType.BRANCH_KNOWN, TestType.BRANCH_RANDOM),
                        msg -> {
                            sent.add(msg.getRequestBody().toString());
                            if (sent.size() == 1) {
                                reply(msg, "429 X", "slow down");
                            } else {
                                reply(msg, "200 X", "No result.");
                            }
                        });
        assertFalse(result.getFindings().contains(FindingType.BRANCH_GAP));
        assertEquals(3, sent.size());
    }

    @Test
    void aPhraseOfTheHappyPageIsNotARejection() throws Exception {
        FormControlRecord record = record(TOKEN + "=CW-tok");
        manualBaseline(record, "Security check passed. Order 1001 saved.");
        TestRunResult result =
                run(
                        record,
                        EnumSet.of(TestType.TOKEN_ABSENT),
                        msg -> reply(msg, "200 X", "Security check passed. Order 1002 saved."));
        assertEquals(
                ResponseComparator.Verdict.DISTINCT, result.getOutcomes().get(0).getVerdict());
        assertFalse(result.summary().contains("no gap found"), result.summary());
    }

    @Test
    void aValidationRejectionClearsTheOldFinding() throws Exception {
        FormControlRecord record = record(TOKEN + "=CW-tok");
        manualBaseline(record, "Order saved.");
        record.setFindings(Set.of(FindingType.CLIENT_ONLY_ENFORCEMENT.name()));
        run(
                record,
                EnumSet.of(TestType.TOKEN_ABSENT),
                msg -> reply(msg, "200 X", "Please tick the box and try again"));
        assertTrue(record.getFindings().isEmpty());
    }

    @Test
    void theFixedStatusRemovesAnUnconfirmedFinding() throws Exception {
        for (boolean fixed : new boolean[] {false, true}) {
            FormControlRecord record = record(TOKEN + "=CW-tok");
            manualBaseline(record, "Order saved.");
            record.setFindings(Set.of(FindingType.CLIENT_ONLY_ENFORCEMENT.name()));
            record.setTriageStatus(fixed ? TriageStatus.FIXED : TriageStatus.OPEN);
            record.setTriageNote("CW-note");
            run(
                    record,
                    EnumSet.of(TestType.TOKEN_ABSENT),
                    msg -> reply(msg, "200 X", "Another page."));
            assertEquals(fixed, record.getFindings().isEmpty());
            assertEquals("CW-note", record.getTriageNote());
        }
    }

    @Test
    void aThrottledRunKeepsAFixedFinding() throws Exception {
        FormControlRecord record = record(TOKEN + "=CW-tok");
        record.setFindings(Set.of(FindingType.CLIENT_ONLY_ENFORCEMENT.name()));
        record.setTriageStatus(TriageStatus.FIXED);
        run(record, EnumSet.of(TestType.TOKEN_ABSENT), msg -> reply(msg, "429 X", "slow down"));
        assertFalse(record.getFindings().isEmpty());
    }

    @Test
    void oneDoubleUseReplayDoesNotClearTheReuseFinding() throws Exception {
        FormControlRecord record = record(TOKEN + "=CW-tok");
        manualBaseline(record, "Order saved.");
        record.setFindings(Set.of(FindingType.TOKEN_REUSE_ACCEPTED.name()));
        LinkedHashMap<String, String> values = new LinkedHashMap<>();
        values.put(TOKEN, "CW-tok");
        tokens.restore(new CapturedToken("CW-tok", record.getKey(), 1L, 0, values));
        config.setTestAbsent(false);
        int[] count = {0};
        run(
                record,
                EnumSet.of(TestType.TOKEN_DOUBLE_USE),
                msg -> {
                    if (count[0]++ == 0) {
                        reply(msg, "200 X", "Order saved.");
                    } else {
                        reply(msg, "429 X", "slow down");
                    }
                });
        assertTrue(record.getFindings().contains(FindingType.TOKEN_REUSE_ACCEPTED.name()));
    }
}
