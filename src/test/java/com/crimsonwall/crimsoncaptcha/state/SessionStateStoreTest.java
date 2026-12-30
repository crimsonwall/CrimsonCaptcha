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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsoncaptcha.alert.FindingType;
import com.crimsonwall.crimsoncaptcha.catalog.ControlFamily;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.test.ResponseComparator.Verdict;
import com.crimsonwall.crimsoncaptcha.test.ResponseFingerprint;
import com.crimsonwall.crimsoncaptcha.test.TestOutcome;
import com.crimsonwall.crimsoncaptcha.test.TestRunResult;
import com.crimsonwall.crimsoncaptcha.test.TestType;
import com.crimsonwall.crimsoncaptcha.token.TokenStore;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;

class SessionStateStoreTest {

    @TempDir Path tempDir;

    @Test
    void roundTripsRecordsTokensAndResults() throws Exception {
        FormControlRecord record =
                new FormControlRecord(
                        "POST|https://example.com/login",
                        "example.com",
                        "https://example.com/login",
                        "POST",
                        ControlFamily.VENDOR_CHALLENGE);
        record.setVendorId("recaptcha-v2");
        record.setVendorName("Google reCAPTCHA v2");
        record.setTokenField("g-recaptcha-response");
        record.setTokenCookie("aws-waf-token");
        LinkedHashMap<String, String> fields = new LinkedHashMap<>();
        fields.put("username", "alice");
        fields.put("g-recaptcha-response", "TOKEN");
        record.setFields(fields);
        record.setHoneypotFields(List.of("website"));
        record.setTimeTrapFields(List.of("form_time"));
        record.setSourcePageUrl("https://example.com/login");
        record.setSourceHistoryId(42);
        record.recordBaseline(
                new ResponseFingerprint(
                        2,
                        ResponseFingerprint.RedirectClass.NONE,
                        "abcdef",
                        false,
                        "application/json"),
                FormControlRecord.BaselineSource.MANUAL,
                123L,
                42);
        HttpMessage template =
                new HttpMessage(
                        new HttpRequestHeader(
                                "POST https://example.com/login HTTP/1.1\r\nHost: example.com"));
        template.getRequestHeader().setHeader("Content-Type", "application/x-www-form-urlencoded");
        template.getRequestBody().setBody("username=alice&g-recaptcha-response=TOKEN");
        record.setRequestTemplate(template);
        record.setLastTested(1234L);
        record.setLastTestSummary("1 req: VERIFICATION_GAP");
        record.setFindings(List.of(FindingType.VERIFICATION_GAP.name()));

        TokenStore tokens = new TokenStore(3);
        LinkedHashMap<String, String> tuple = new LinkedHashMap<>();
        tuple.put("g-recaptcha-response", "TOKEN");
        tokens.capture(record.getKey(), "TOKEN", tuple, 42);

        TestOutcome outcome =
                TestOutcome.restore(
                        TestType.TOKEN_GARBAGE,
                        "token field(s) set to garbage",
                        "POST https://example.com/login (37B body)",
                        "HTTP 200 (11B body)",
                        Verdict.MATCHES_HAPPY,
                        FindingType.VERIFICATION_GAP,
                        "note",
                        false,
                        "",
                        "username=alice&g-recaptcha-response=GARBAGE",
                        "{\"ok\":true}");
        TestRunResult result =
                TestRunResult.restore(record.getKey(), List.of(outcome), 2, false);

        Path file = tempDir.resolve("nested/session-1.json");
        SessionStateStore.save(file, List.of(record), tokens, Map.of(record.getKey(), result));
        assertTrue(Files.isRegularFile(file));

        String bundleJson =
                SessionStateStore.toJson(List.of(record), tokens, Map.of(record.getKey(), result));
        SessionStateStore.Snapshot parsed = SessionStateStore.parse(bundleJson);
        assertEquals(1, parsed.records.size());
        assertEquals("TOKEN", parsed.tokens.get(0).getValue());
        assertEquals(1, parsed.results.size());

        SessionStateStore.Snapshot snapshot = SessionStateStore.load(file);
        assertEquals(1, snapshot.records.size());
        FormControlRecord restored = snapshot.records.get(0);
        assertEquals(record.getKey(), restored.getKey());
        assertEquals("alice", restored.getFields().get("username"));
        assertEquals("g-recaptcha-response", restored.getTokenField());
        assertEquals("aws-waf-token", restored.getTokenCookie());
        assertEquals(ControlFamily.VENDOR_CHALLENGE, restored.getFamily());
        assertEquals(List.of("website"), restored.getHoneypotFields());
        assertEquals(List.of("form_time"), restored.getTimeTrapFields());
        assertEquals("https://example.com/login", restored.getSourcePageUrl());
        assertEquals(42, restored.getSourceHistoryId());
        assertTrue(restored.getFindings().contains(FindingType.VERIFICATION_GAP.name()));
        assertNotNull(restored.getHappyFingerprint());
        assertEquals(1, restored.getBaselineHistory().size());
        assertEquals(FormControlRecord.BaselineSource.MANUAL, restored.getBaselineHistory().get(0).getSource());
        assertEquals(42, restored.getBaselineHistory().get(0).getHistoryId());
        assertEquals("abcdef", restored.getHappyFingerprint().getBodyHash());
        assertEquals("application/json", restored.getHappyFingerprint().getContentType());
        assertNotNull(restored.getRequestTemplate());
        assertEquals(
                "username=alice&g-recaptcha-response=TOKEN",
                restored.getRequestTemplate().getRequestBody().toString());

        assertEquals(1, snapshot.tokens.size());
        assertEquals("TOKEN", snapshot.tokens.get(0).getValue());
        assertEquals("TOKEN", snapshot.tokens.get(0).getFieldValues().get("g-recaptcha-response"));

        TestRunResult restoredResult = snapshot.results.get(record.getKey());
        assertNotNull(restoredResult);
        assertEquals(2, restoredResult.getRequestsSent());
        assertEquals(1, restoredResult.getOutcomes().size());
        TestOutcome restoredOutcome = restoredResult.getOutcomes().get(0);
        assertEquals(TestType.TOKEN_GARBAGE, restoredOutcome.getTestType());
        assertEquals(Verdict.MATCHES_HAPPY, restoredOutcome.getVerdict());
        assertEquals(FindingType.VERIFICATION_GAP, restoredOutcome.getFinding());
        assertEquals(1, restoredResult.getFindings().size());
    }
}
