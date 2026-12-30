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
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsoncaptcha.ExtensionCrimsonCaptcha;
import com.crimsonwall.crimsoncaptcha.alert.FindingType;
import com.crimsonwall.crimsoncaptcha.catalog.ControlFamily;
import com.crimsonwall.crimsoncaptcha.catalog.ControlStore;
import com.crimsonwall.crimsoncaptcha.catalog.DetectionCatalog;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.config.CaptchaConfig;
import com.crimsonwall.crimsoncaptcha.state.EvidenceExporter;
import com.crimsonwall.crimsoncaptcha.test.ResponseComparator.Verdict;
import com.crimsonwall.crimsoncaptcha.token.TokenStore;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;

/** Regression tests for the review findings. No test opens a network connection. */
class ReviewFixTest {

    private static final String ACTION = "https://auth.crimsonwall.com/login";
    private static final String TOKEN = "g-recaptcha-response";

    private final ResponseComparator comparator = new ResponseComparator(List.of());

    private static CaptchaConfig config() {
        CaptchaConfig config = new CaptchaConfig();
        config.setPaceMillis(0);
        config.setMaxRequestsPerAction(15);
        return config;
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
                                        + "Content-Type: application/x-www-form-urlencoded\r\n"
                                        + "Cookie: session=CW-session"));
        template.getRequestBody().setBody(body);
        record.setRequestTemplate(template);
        record.setFields(RequestMutator.parseQuery(body));
        return record;
    }

    private static void reply(HttpMessage msg, String head, String body) throws Exception {
        msg.setResponseHeader(
                new HttpResponseHeader("HTTP/1.1 " + head + "\r\nContent-Type: text/html\r\n"));
        msg.getResponseBody().setBody(body);
    }

    private static HttpMessage response(String head, String body) throws Exception {
        HttpMessage msg =
                new HttpMessage(new HttpRequestHeader("POST " + ACTION + " HTTP/1.1"));
        reply(msg, head, body);
        return msg;
    }

    private TestRunResult run(
            FormControlRecord record, EnumSet<TestType> tests, CaptchaTestEngine.RequestSender sender) {
        return new CaptchaTestEngine(
                        config(),
                        DetectionCatalog.loadDefault(),
                        new TokenStore(3),
                        sender,
                        comparator)
                .run(record, tests);
    }

    @Test
    void refreshDoesNotSendCredentialsToAnotherHost() throws Exception {
        FormControlRecord record = record("csrf_token=CW-csrf&" + TOKEN + "=CW-tok");
        record.setSourcePageUrl("https://other.crimsonwall.com/page");
        List<String> urls = new ArrayList<>();
        run(
                record,
                EnumSet.of(TestType.TOKEN_ABSENT),
                msg -> {
                    urls.add(msg.getRequestHeader().getURI().toString());
                    reply(msg, "403 X", "captcha required");
                });
        assertEquals(List.of(ACTION), urls);
    }

    @Test
    void redirectTargetIsPartOfTheFingerprint() throws Exception {
        assertNotEquals(
                comparator.fingerprint(response("302 X\r\nLocation: /dashboard", "")),
                comparator.fingerprint(response("302 X\r\nLocation: /register?err=1", "")));
    }

    @Test
    void differentAbsentResponseIsInconclusiveNotBlocked() throws Exception {
        FormControlRecord record = record(TOKEN + "=CW-tok");
        record.setHappyFingerprint(
                comparator.fingerprint(response("200 X", "Thanks. Order 1001 saved.")));
        TestRunResult result =
                run(
                        record,
                        EnumSet.of(TestType.TOKEN_ABSENT),
                        msg -> reply(msg, "200 X", "Thanks. Order 1002 saved."));
        assertEquals(Verdict.DISTINCT, result.getOutcomes().get(0).getVerdict());
        assertTrue(result.summary().contains("inconclusive"), result.summary());
    }

    @Test
    void widgetScriptDoesNotDisableTheBaseline() throws Exception {
        HttpMessage page =
                response(
                        "200 X",
                        "<script src=\"https://crimsonwall.com/recaptcha/api.js\"></script>"
                                + "<div class=\"g-recaptcha\"></div><p>Welcome</p>");
        assertTrue(BaselineHeuristics.looksSuccessful(page, comparator.fingerprint(page)));
        HttpMessage blocked = response("200 X", "<p>Please complete the captcha</p>");
        assertFalse(BaselineHeuristics.looksSuccessful(blocked, comparator.fingerprint(blocked)));
    }

    @Test
    void manualBaselineIsNotDiscarded() throws Exception {
        FormControlRecord record = record(TOKEN + "=CW-tok");
        String body = "<p>Saved. Security check passed.</p>";
        record.recordBaseline(
                comparator.fingerprint(response("200 X", body)),
                FormControlRecord.BaselineSource.MANUAL,
                1L,
                0);
        TestRunResult result =
                run(record, EnumSet.of(TestType.TOKEN_ABSENT), msg -> reply(msg, "200 X", body));
        assertTrue(result.getFindings().contains(FindingType.CLIENT_ONLY_ENFORCEMENT));
    }

    @Test
    void getParametersAreNotEncodedTwice() throws Exception {
        HttpMessage msg =
                new HttpMessage(
                        new HttpRequestHeader(
                                "GET https://crimsonwall.com/s?q=crimson%40crimsonwall.com&x=a%26b&t=CW"
                                        + " HTTP/1.1"));
        assertTrue(RequestMutator.removeField(msg, "t"));
        assertEquals(
                "q=crimson%40crimsonwall.com&x=a%26b",
                msg.getRequestHeader().getURI().getEscapedQuery());
    }

    @Test
    void reportOnlyRecordDoesNotChangeARealFormRecord() throws Exception {
        for (boolean reportFirst : new boolean[] {false, true}) {
            ControlStore store = new ControlStore();
            FormControlRecord form = record(TOKEN + "=CW-tok");
            FormControlRecord page =
                    new FormControlRecord(
                            form.getKey(), form.getHost(), ACTION, "POST", form.getFamily());
            page.setVendorName("crimson-page-script");
            page.setReportOnly(true);
            store.upsert(reportFirst ? page : form);
            store.upsert(reportFirst ? form : page);
            assertFalse(store.get(form.getKey()).isReportOnly());
        }
    }

    @Test
    void edgeCookieAloneDoesNotCreateARecord() throws Exception {
        ExtensionCrimsonCaptcha ext = new ExtensionCrimsonCaptcha();
        HttpMessage msg =
                new HttpMessage(
                        new HttpRequestHeader(
                                "GET https://crimsonwall.com/a.png HTTP/1.1\r\nCookie: __cf_bm=CW-abc"));
        assertNull(ext.adHocRecordAutomatic(msg));
        assertEquals(0, ext.getControlStore().size());
    }

    @Test
    void panelRunKeepsTheScopeOption() {
        CaptchaConfig config = config();
        config.setRequireScopeForRuns(true);
        assertTrue(RunPolicy.fromConfig(config).orRequireScope(false).isRequireScope());
    }

    @Test
    void incompleteRunKeepsEarlierFindings() throws Exception {
        FormControlRecord record = record(TOKEN + "=CW-tok");
        record.setFindings(Set.of(FindingType.CLIENT_ONLY_ENFORCEMENT.name()));
        TestRunResult result =
                run(
                        record,
                        EnumSet.of(TestType.TOKEN_ABSENT),
                        msg -> reply(msg, "429 X", "too many requests"));
        assertTrue(record.getFindings().contains(FindingType.CLIENT_ONLY_ENFORCEMENT.name()));
        assertFalse(result.summary().contains("no gap found"), result.summary());
    }

    @Test
    void echoedIdentityIsNotABranchGap() throws Exception {
        FormControlRecord record = record("username=crimson-user&" + TOKEN + "=CW-tok");
        TestRunResult result =
                run(
                        record,
                        EnumSet.of(TestType.BRANCH_KNOWN, TestType.BRANCH_RANDOM),
                        msg -> {
                            LinkedHashMap<String, String> sent =
                                    RequestMutator.parseQuery(msg.getRequestBody().toString());
                            reply(msg, "200 X", "No result for " + sent.get("username"));
                        });
        assertFalse(result.getFindings().contains(FindingType.BRANCH_GAP));
    }

    @Test
    void evidenceMasksPasswordsAndFormSecrets() {
        String[] samples = {
            "username=a&password=CW-pass-1",
            "GET /login?user%5Bpasswd%5D=CW-pass-1 HTTP/1.1",
            "{\"password\":\"CW-pass-1\"}",
            "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nCW-pass-1\r\n--b--",
            "<input type=\"hidden\" name=\"csrf_token\" value=\"CW-pass-1\">"
        };
        for (String sample : samples) {
            String out = EvidenceExporter.redactText(sample, List.of());
            assertFalse(out.contains("CW-pass-1"), out);
        }
    }

    @Test
    void imageCaptchaPatternHandlesHostileInput() {
        DetectionCatalog catalog = DetectionCatalog.loadDefault();
        String hostile = "<img src='x' ".repeat(20000) + "http://".repeat(20000);
        assertTimeoutPreemptively(Duration.ofSeconds(20), () -> catalog.matchBody(hostile));
        assertTrue(
                catalog.matchBody("<img src=\"/img/captcha.php?x=1.png\">").stream()
                        .anyMatch(h -> h.vendor.getId().equals("self-hosted-image")));
    }
}
