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

import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;

/** Faults that a live ZAP run found. */
class LiveRunFixTest {

    @Test
    void theContentLengthFollowsTheChangedBody() throws Exception {
        HttpMessage msg =
                new HttpMessage(
                        new HttpRequestHeader(
                                "POST http://crimsonwall.com/a HTTP/1.1\r\n"
                                        + "Host: crimsonwall.com\r\nContent-Length: 85\r\n\r\n"));
        msg.getRequestBody().setBody("user=CW");

        CaptchaTestEngine.fixContentLength(msg);

        assertEquals(7, msg.getRequestHeader().getContentLength());
    }

    @Test
    void aSuccessPageCanNameACaptcha() throws Exception {
        assertFalse(marked("<h1>CAPTCHA accepted</h1><p>You passed the challenge.</p>"));
        assertTrue(marked("<p>Please complete the captcha</p>"));
        assertTrue(marked("<p>Invalid captcha</p>"));
    }

    private static boolean marked(String body) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setResponseHeader(
                new HttpResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"));
        msg.setResponseBody(body);
        return new ResponseComparator(null).fingerprint(msg).hasChallengeMarkers();
    }
}
