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
import com.crimsonwall.crimsoncaptcha.token.TokenStore;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;

/** Regression tests for the third review. No test opens a network connection. */
class ThirdReviewTest {

    private static final String ACTION = "https://auth.crimsonwall.com/login";
    private static final String TOKEN = "g-recaptcha-response";

    private final ResponseComparator comparator = new ResponseComparator(List.of());
    private final CaptchaConfig config = new CaptchaConfig();

    ThirdReviewTest() {
        config.setPaceMillis(0);
    }

    private static void reply(HttpMessage msg, String head, String body) throws Exception {
        msg.setResponseHeader(
                new HttpResponseHeader("HTTP/1.1 " + head + "\r\nContent-Type: text/html\r\n"));
        msg.getResponseBody().setBody(body);
    }

    private static HttpMessage response(String head, String body) throws Exception {
        HttpMessage msg = new HttpMessage(new HttpRequestHeader("POST " + ACTION + " HTTP/1.1"));
        reply(msg, head, body);
        return msg;
    }

    @Test
    void vendorSpellingsOfARejectionAreNotSuccess() throws Exception {
        for (String body :
                new String[] {
                    "Please complete the reCAPTCHA.",
                    "Invalid reCAPTCHA",
                    "Please complete the hCaptcha",
                    "{\"ok\":false,\"message\":\"reCAPTCHA validation failed\"}",
                    "hCaptcha verification unsuccessful",
                    "Missing captcha token",
                    "The reCAPTCHA response is missing"
                }) {
            HttpMessage page = response("200 X", body);
            assertFalse(
                    BaselineHeuristics.looksSuccessful(page, comparator.fingerprint(page)), body);
        }
        for (String body :
                new String[] {
                    "reCAPTCHA accepted. Welcome.",
                    "hCaptcha verification successful",
                    "This site is protected by reCAPTCHA."
                }) {
            HttpMessage page = response("200 X", body);
            assertTrue(
                    BaselineHeuristics.looksSuccessful(page, comparator.fingerprint(page)), body);
        }
    }

    @Test
    void anEchoAfterAnEscapeIsRemoved() throws Exception {
        for (String prefix : new String[] {"No%20result%20for%20", "q%3D", "%22", "x\\n"}) {
            assertEquals(
                    comparator.fingerprint(
                            response("200 X", prefix + "crimson-user"),
                            "crimson-user",
                            "crimson-other"),
                    comparator.fingerprint(
                            response("200 X", prefix + "crimson-other"),
                            "crimson-user",
                            "crimson-other"),
                    prefix);
        }
    }

    private FormControlRecord record() throws Exception {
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
                                "POST " + ACTION + " HTTP/1.1\r\n"
                                        + "Content-Type: application/x-www-form-urlencoded"));
        template.getRequestBody().setBody(TOKEN + "=CW-tok");
        record.setRequestTemplate(template);
        record.recordBaseline(
                comparator.fingerprint(response("200 X", "Order saved.")),
                FormControlRecord.BaselineSource.MANUAL,
                1L,
                0);
        record.setFindings(Set.of(FindingType.CLIENT_ONLY_ENFORCEMENT.name()));
        record.setTriageStatus(TriageStatus.FIXED);
        return record;
    }

    private boolean findingStays(String head, String body) throws Exception {
        FormControlRecord record = record();
        new CaptchaTestEngine(
                        config,
                        DetectionCatalog.loadDefault(),
                        new TokenStore(3),
                        msg -> reply(msg, head, body),
                        comparator)
                .run(record, EnumSet.of(TestType.TOKEN_ABSENT));
        return record.getFindings().contains(FindingType.CLIENT_ONLY_ENFORCEMENT.name());
    }

    @Test
    void aServerErrorOrAFirewallBlockKeepsTheFinding() throws Exception {
        assertTrue(findingStays("500 X", "Internal error"));
        assertTrue(findingStays("502 X", "Bad gateway"));
        assertTrue(findingStays("403 X", "Forbidden"));
        // A rejection by the control still removes the finding.
        assertFalse(findingStays("403 X", "CAPTCHA verification failed"));
        assertFalse(findingStays("400 X", "Bad request"));
    }

    @Test
    void aConfirmedFindingOpensAFixedRecord() throws Exception {
        FormControlRecord record = record();
        new CaptchaTestEngine(
                        config,
                        DetectionCatalog.loadDefault(),
                        new TokenStore(3),
                        msg -> reply(msg, "200 X", "Order saved."),
                        comparator)
                .run(record, EnumSet.of(TestType.TOKEN_ABSENT));
        assertEquals(TriageStatus.OPEN, record.getTriageStatus());
    }
}
