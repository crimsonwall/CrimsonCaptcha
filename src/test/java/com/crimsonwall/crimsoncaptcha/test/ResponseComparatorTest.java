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

import static org.junit.jupiter.api.Assertions.*;

import com.crimsonwall.crimsoncaptcha.test.ResponseComparator.Verdict;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;

class ResponseComparatorTest {

    private final ResponseComparator comparator = new ResponseComparator(List.of());

    private static HttpMessage response(
            int status, String location, String body, String requestUri) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader(
                new HttpRequestHeader("GET " + requestUri + " HTTP/1.1\r\nHost: example.com"));
        StringBuilder head =
                new StringBuilder("HTTP/1.1 ")
                        .append(status)
                        .append(" Status\r\n");
        if (location != null) {
            head.append("Location: ").append(location).append("\r\n");
        }
        msg.setResponseHeader(new HttpResponseHeader(head.toString()));
        msg.getResponseBody().setBody(body == null ? "" : body);
        return msg;
    }

    @Test
    void masksVolatileValues() throws Exception {
        ResponseFingerprint a =
                comparator.fingerprint(
                        response(
                                200,
                                null,
                                "{\"ok\":true,\"csrf_token\":\"AbCdEf12345678\","
                                        + "\"ts\":\"2026-09-16T10:00:00Z\"}",
                                "/login"));
        ResponseFingerprint b =
                comparator.fingerprint(
                        response(
                                200,
                                null,
                                "{\"ok\":true,\"csrf_token\":\"ZzYxWv98765432\","
                                        + "\"ts\":\"2026-09-16T23:59:59Z\"}",
                                "/login"));
        assertEquals(a, b, "volatile token/timestamp differences must be masked away");
    }

    @Test
    void detectsInformationBearingDifferences() throws Exception {
        ResponseFingerprint a =
                comparator.fingerprint(response(200, null, "Welcome back", "/login"));
        ResponseFingerprint b =
                comparator.fingerprint(response(200, null, "Invalid captcha, try again", "/login"));
        assertNotEquals(a, b);
        assertTrue(comparator.diverges(a, b));
    }

    @Test
    void redirectClassDistinguishesTargets() throws Exception {
        ResponseFingerprint same =
                comparator.fingerprint(response(302, "/login?error=captcha", null, "/login"));
        ResponseFingerprint other =
                comparator.fingerprint(response(302, "/welcome", null, "/login"));
        assertEquals(ResponseFingerprint.RedirectClass.SAME_PATH, same.getRedirect());
        assertEquals(ResponseFingerprint.RedirectClass.OTHER, other.getRedirect());
        assertNotEquals(same, other);
    }

    @Test
    void classifyMatchesHappyAndBlocked() throws Exception {
        ResponseFingerprint happy =
                comparator.fingerprint(response(302, "/welcome", null, "/login"));
        ResponseFingerprint blocked =
                comparator.fingerprint(response(200, null, "Please complete the captcha", "/login"));
        ResponseFingerprint bypass =
                comparator.fingerprint(response(302, "/welcome", null, "/login"));
        ResponseFingerprint rejected =
                comparator.fingerprint(response(200, null, "Please complete the captcha", "/login"));

        assertEquals(Verdict.MATCHES_HAPPY, comparator.classify(bypass, happy, blocked));
        assertEquals(Verdict.MATCHES_BLOCKED, comparator.classify(rejected, happy, blocked));
        ResponseFingerprint distinct =
                comparator.fingerprint(response(401, null, "unauthorized", "/login"));
        assertEquals(Verdict.DISTINCT, comparator.classify(distinct, happy, blocked));
    }

    @Test
    void identicalBaselinesAreInconclusive() throws Exception {
        ResponseFingerprint same =
                comparator.fingerprint(response(200, null, "ok", "/login"));
        assertEquals(
                Verdict.INCONCLUSIVE, comparator.classify(same, same, same));
    }

    @Test
    void noHappyBaselineAllowsPossibleBypassOnlyWithoutMarkers() throws Exception {
        ResponseFingerprint blocked =
                comparator.fingerprint(response(200, null, "Captcha required", "/login"));
        ResponseFingerprint processed =
                comparator.fingerprint(response(200, null, "{\"ok\":true}", "/login"));
        ResponseFingerprint sameAsBlocked =
                comparator.fingerprint(response(200, null, "Captcha required", "/login"));

        assertEquals(Verdict.POSSIBLE_BYPASS, comparator.classify(processed, null, blocked));
        assertEquals(Verdict.MATCHES_BLOCKED, comparator.classify(sameAsBlocked, null, blocked));
    }

    @Test
    void masksUuidAndMillisecondEpochsButKeepsMeaningfulLongWords() throws Exception {
        ResponseFingerprint a =
                comparator.fingerprint(
                        response(
                                200,
                                null,
                                "id=550e8400-e29b-41d4-a716-446655440000 ts=1758000000000 order=ORD-2026-000000000001",
                                "/x"));
        ResponseFingerprint b =
                comparator.fingerprint(
                        response(
                                200,
                                null,
                                "id=123e4567-e89b-12d3-a456-426614174000 ts=1768000000000 order=ORD-2026-000000000001",
                                "/x"));
        assertEquals(a, b);
        ResponseFingerprint c =
                comparator.fingerprint(
                        response(200, null, "product=meaningfulidentifier00000001", "/x"));
        ResponseFingerprint d =
                comparator.fingerprint(
                        response(200, null, "product=differentidentifier0000002", "/x"));
        assertNotEquals(c, d, "meaningful identifiers must not be masked away");
    }

    @Test
    void relativeAndCrossHostRedirectsAreResolved() throws Exception {
        ResponseFingerprint same =
                comparator.fingerprint(response(302, "welcome", null, "/app/login"));
        assertEquals(ResponseFingerprint.RedirectClass.OTHER, same.getRedirect());
        ResponseFingerprint samePath =
                comparator.fingerprint(response(302, "login?x=1", null, "/app/login"));
        assertEquals(ResponseFingerprint.RedirectClass.SAME_PATH, samePath.getRedirect());
        ResponseFingerprint crossHost =
                comparator.fingerprint(response(302, "https://evil.example/login", null, "/login"));
        assertEquals(ResponseFingerprint.RedirectClass.OTHER, crossHost.getRedirect());
    }

    @Test
    void contentTypeIsPartOfTheFingerprint() throws Exception {
        HttpMessage html = response(200, null, "{\"ok\":true}", "/api");
        html.getResponseHeader().setHeader("Content-Type", "text/html; charset=utf-8");
        HttpMessage json = response(200, null, "{\"ok\":true}", "/api");
        json.getResponseHeader().setHeader("Content-Type", "application/json; charset=utf-8");
        assertNotEquals(comparator.fingerprint(html), comparator.fingerprint(json));
    }

    @Test
    void detectsChallengeMarkers() throws Exception {
        ResponseFingerprint marked =
                comparator.fingerprint(response(200, null, "Verify you are human", "/login"));
        assertTrue(marked.hasChallengeMarkers());
        ResponseFingerprint plain =
                comparator.fingerprint(response(200, null, "welcome", "/login"));
        assertFalse(plain.hasChallengeMarkers());
    }
}
