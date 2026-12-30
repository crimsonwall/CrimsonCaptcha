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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;

class BaselineHeuristicsTest {

    private final ResponseComparator comparator = new ResponseComparator(List.of());

    private static HttpMessage response(int status, String location, String body) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader(
                new HttpRequestHeader("POST http://example.com/login HTTP/1.1\r\nHost: example.com"));
        StringBuilder head = new StringBuilder("HTTP/1.1 ").append(status).append(" Status\r\n");
        if (location != null) {
            head.append("Location: ").append(location).append("\r\n");
        }
        msg.setResponseHeader(new HttpResponseHeader(head.toString()));
        msg.getResponseBody().setBody(body == null ? "" : body);
        return msg;
    }

    private boolean successful(HttpMessage msg) {
        return BaselineHeuristics.looksSuccessful(msg, comparator.fingerprint(msg));
    }

    @Test
    void acceptsSuccessShapes() throws Exception {
        assertTrue(successful(response(200, null, "{\"ok\":true}")));
        assertTrue(successful(response(200, null, "")));
        assertTrue(successful(response(302, "/welcome", "")));
    }

    @Test
    void rejectsErrorChallengeAndThrottleShapes() throws Exception {
        assertFalse(successful(response(200, null, "Invalid username or password")));
        assertFalse(successful(response(200, null, "Captcha required")));
        assertFalse(successful(response(200, null, "Too many requests, try again later")));
        assertFalse(successful(response(302, "/login?error=1", "")));
        assertFalse(successful(response(403, null, "Forbidden")));
        assertFalse(successful(response(429, null, "slow down")));
        assertFalse(successful(response(503, null, "unavailable")));
    }
}
