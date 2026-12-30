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
package com.crimsonwall.crimsoncaptcha.state;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsoncaptcha.alert.FindingType;
import com.crimsonwall.crimsoncaptcha.catalog.ControlFamily;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.config.CaptchaConfig;
import com.crimsonwall.crimsoncaptcha.test.ResponseComparator.Verdict;
import com.crimsonwall.crimsoncaptcha.test.TestOutcome;
import com.crimsonwall.crimsoncaptcha.test.TestRunResult;
import com.crimsonwall.crimsoncaptcha.test.TestType;
import com.crimsonwall.crimsoncaptcha.token.TokenStore;
import java.util.List;
import java.util.Map;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;

class EvidenceExporterTest {

    @Test
    void exportsVersionedRedactedEvidence() {
        FormControlRecord record =
                new FormControlRecord(
                        "POST|https://example.com/login",
                        "example.com",
                        "https://example.com/login",
                        "POST",
                        ControlFamily.VENDOR_CHALLENGE);
        record.setTokenField("g-recaptcha-response");
        record.setBaselineSource(FormControlRecord.BaselineSource.MANUAL);
        record.setBaselineCapturedAt(123L);
        record.setBaselineHistoryId(7);

        TokenStore tokens = new TokenStore(3);
        tokens.capture(
                record.getKey(),
                "SECRETTOKEN12345",
                Map.of("g-recaptcha-response", "SECRETTOKEN12345"),
                7);

        TestOutcome outcome =
                TestOutcome.restore(
                        TestType.TOKEN_GARBAGE,
                        "token set to garbage",
                        "POST https://example.com/login",
                        "HTTP 200",
                        Verdict.MATCHES_HAPPY,
                        FindingType.VERIFICATION_GAP,
                        "",
                        false,
                        "",
                        "username=alice&g-recaptcha-response=GARBAGETOKEN",
                        "{\"ok\":true,\"captcha\":\"GARBAGETOKEN\"}",
                        "POST /login HTTP/1.1\r\nCookie: session=supersecret; theme=dark\r\nAuthorization: Bearer abc123\r\nX-Test: ok",
                        "HTTP/1.1 200 OK\r\nSet-Cookie: session=supersecret\r\nContent-Type: application/json");
        TestRunResult result = TestRunResult.restore(record.getKey(), List.of(outcome), 2, false);

        String json =
                EvidenceExporter.toJson(
                        List.of(record), Map.of(record.getKey(), result), tokens, new CaptchaConfig());
        JSONObject root = new JSONObject(json);
        assertEquals(EvidenceExporter.SCHEMA_VERSION, root.getInt("schemaVersion"));
        assertEquals("CrimsonCaptcha", root.getString("plugin"));
        JSONObject rec = root.getJSONArray("records").getJSONObject(0);
        JSONObject baseline = rec.getJSONObject("baseline");
        assertEquals("MANUAL", baseline.getString("source"));
        assertEquals(7, baseline.getInt("historyId"));
        assertTrue(rec.getJSONArray("capturedTokens").length() == 1);
        assertFalse(json.contains("supersecret"));
        assertFalse(json.contains("Bearer abc123"));
        assertFalse(json.contains("SECRETTOKEN12345"));
        assertFalse(json.contains("GARBAGETOKEN"));
        JSONObject o = rec.getJSONArray("outcomes").getJSONObject(0);
        String reqHeaders = o.getString("requestHeaders");
        assertTrue(reqHeaders.contains("Cookie: <redacted>"), reqHeaders);
        assertTrue(reqHeaders.contains("X-Test: ok"), reqHeaders);
        assertTrue(o.getString("responseHeaders").contains("Set-Cookie: <redacted>"));
        assertTrue(o.getString("requestBody").contains("<redacted-token>"));
        assertTrue(o.getString("responseBody").contains("<redacted-token>"));
        assertEquals("VERIFICATION_GAP", o.getString("finding"));
    }

    @Test
    void redactHeadersLeavesSafeHeadersIntact() {
        String raw = "Host: example.com\r\nCookie: a=b\r\nX-Custom: value\r\nAuthorization: Basic x";
        String redacted = EvidenceExporter.redactHeaders(raw);
        assertTrue(redacted.contains("Host: example.com"));
        assertTrue(redacted.contains("X-Custom: value"));
        assertTrue(redacted.contains("Cookie: <redacted>"));
        assertTrue(redacted.contains("Authorization: <redacted>"));
    }
}
