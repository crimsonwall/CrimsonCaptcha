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
package com.crimsonwall.crimsoncaptcha;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsoncaptcha.catalog.ControlFamily;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.test.ResponseComparator;
import com.crimsonwall.crimsoncaptcha.test.ResponseFingerprint;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.parosproxy.paros.network.HttpSender;

/** Checks the proxy listener and the session change. */
class ExtensionCaptureTest {

    private static final String ACTION = "https://auth.crimsonwall.com/login";
    private static final String TOKEN = "g-recaptcha-response";

    private final ExtensionCrimsonCaptcha ext = new ExtensionCrimsonCaptcha();

    private FormControlRecord record() {
        FormControlRecord record =
                new FormControlRecord(
                        "POST|" + ACTION,
                        "auth.crimsonwall.com",
                        ACTION,
                        "POST",
                        ControlFamily.VENDOR_CHALLENGE);
        record.setVendorId("recaptcha-v2");
        record.setTokenField(TOKEN);
        return ext.getControlStore().upsert(record);
    }

    private static HttpMessage request(String cookie, String csrf, String extra) throws Exception {
        HttpMessage msg =
                new HttpMessage(
                        new HttpRequestHeader(
                                "POST " + ACTION + " HTTP/1.1\r\n"
                                        + "Content-Type: application/x-www-form-urlencoded\r\n"
                                        + "Cookie: session=" + cookie + extra));
        msg.getRequestBody().setBody("csrf_token=" + csrf + "&" + TOKEN + "=CW-tok");
        return msg;
    }

    private void proxy(HttpMessage msg, String body) throws Exception {
        ext.onHttpRequestSend(msg, HttpSender.PROXY_INITIATOR, null);
        msg.setResponseHeader(
                new HttpResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"));
        msg.getResponseBody().setBody(body);
        ext.onHttpResponseReceive(msg, HttpSender.PROXY_INITIATOR, null);
    }

    @Test
    void aFormShownAgainIsNotAnAutomaticBaseline() throws Exception {
        FormControlRecord record = record();
        proxy(
                request("CW-a", "CW-1", ""),
                "<form method=post action=/login><div class=g-recaptcha></div></form>");
        assertNull(record.getHappyFingerprint());
    }

    @Test
    void aManualBaselineStaysAndGetsTheNewLogin() throws Exception {
        FormControlRecord record = record();
        ResponseFingerprint manual =
                new ResponseFingerprint(2, ResponseFingerprint.RedirectClass.NONE, "CW", false);
        record.recordBaseline(manual, FormControlRecord.BaselineSource.MANUAL, 1L, 0);
        record.setRequestTemplate(request("CW-old", "CW-1", "\r\nX-Crimson: CW-keep"));

        proxy(request("CW-new", "CW-2", ""), "<p>Welcome</p>");

        assertEquals(manual, record.getHappyFingerprint());
        HttpMessage template = record.getRequestTemplate();
        assertEquals("session=CW-new", template.getRequestHeader().getHeader("Cookie"));
        assertEquals("CW-keep", template.getRequestHeader().getHeader("X-Crimson"));
        assertTrue(template.getRequestBody().toString().contains("csrf_token=CW-2"));
    }

    @Test
    void anEdgeCookieDoesNotBecomeTheTokenCarrier() throws Exception {
        FormControlRecord record = record();
        record.setTokenField(null);
        record.setVendorId("");
        record.setHoneypotFields(List.of("website"));
        HttpMessage msg =
                new HttpMessage(
                        new HttpRequestHeader(
                                "POST " + ACTION + " HTTP/1.1\r\nCookie: __cf_bm=CW-abc"));
        ext.onHttpRequestSend(msg, HttpSender.PROXY_INITIATOR, null);
        assertNull(record.getTokenCookie());
    }

    @Test
    void theStateStaysForTheSameSessionOnly() {
        ext.switchSession(101L);
        record();
        ext.switchSession(101L);
        assertEquals(1, ext.getControlStore().size());
        ext.switchSession(102L);
        assertEquals(0, ext.getControlStore().size());
    }

    private static FormControlRecord manualRecord(FormControlRecord record, String body)
            throws Exception {
        HttpMessage reply = request("CW-x", "CW-1", "");
        reply.setResponseHeader(
                new HttpResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"));
        reply.getResponseBody().setBody(body);
        record.recordBaseline(
                new ResponseComparator(List.of()).fingerprint(reply),
                FormControlRecord.BaselineSource.MANUAL,
                1L,
                0);
        return record;
    }

    @Test
    void aManualTemplateGetsTheNewCsrfHeader() throws Exception {
        FormControlRecord record = manualRecord(record(), "<p>Welcome</p>");
        record.setRequestTemplate(
                request(
                        "CW-old",
                        "CW-1",
                        "\r\nX-CSRF-Token: CW-csrf-old\r\nX-XSRF-TOKEN: CW-xsrf-old"));

        proxy(
                request(
                        "CW-new",
                        "CW-2",
                        "\r\nX-CSRF-Token: CW-csrf-new\r\nX-XSRF-TOKEN: CW-xsrf-new"
                                + "\r\nX-Crimson-Csrf: CW-extra"),
                "<p>Welcome</p>");

        HttpRequestHeader header = record.getRequestTemplate().getRequestHeader();
        assertEquals("CW-csrf-new", header.getHeader("X-CSRF-Token"));
        assertEquals("CW-xsrf-new", header.getHeader("X-XSRF-TOKEN"));
        assertNull(header.getHeader("X-Crimson-Csrf"));
    }

    @Test
    void aSubmitRestoresTheRemovedManualTemplate() throws Exception {
        String again = "<form method=post action=/login><div class=g-recaptcha></div></form>";
        FormControlRecord record = manualRecord(record(), again);

        proxy(request("CW-new", "CW-2", ""), again);

        assertNotNull(record.getRequestTemplate());
    }

    @Test
    void aLoginRedirectDoesNotChangeTheManualTemplate() throws Exception {
        FormControlRecord record = manualRecord(record(), "<p>Welcome</p>");
        record.setRequestTemplate(request("CW-old", "CW-1", ""));
        HttpMessage msg = request("CW-out", "CW-2", "");
        ext.onHttpRequestSend(msg, HttpSender.PROXY_INITIATOR, null);
        msg.setResponseHeader(
                new HttpResponseHeader("HTTP/1.1 302 Found\r\nLocation: /login?next=a\r\n"));
        ext.onHttpResponseReceive(msg, HttpSender.PROXY_INITIATOR, null);

        assertEquals(
                "session=CW-old",
                record.getRequestTemplate().getRequestHeader().getHeader("Cookie"));
    }
}
