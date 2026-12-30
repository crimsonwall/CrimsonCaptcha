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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsoncaptcha.alert.FindingType;
import com.crimsonwall.crimsoncaptcha.catalog.ControlFamily;
import com.crimsonwall.crimsoncaptcha.catalog.DetectionCatalog;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.config.CaptchaConfig;
import com.crimsonwall.crimsoncaptcha.token.TokenStore;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;

class TestingServiceTest {

    private static HttpMessage response(int status, String body) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setResponseHeader(new HttpResponseHeader("HTTP/1.1 " + status + " X\r\n"));
        msg.getResponseBody().setBody(body);
        return msg;
    }

    private static CaptchaConfig config() {
        CaptchaConfig c = new CaptchaConfig();
        c.setPaceMillis(0);
        c.setMaxRequestsPerAction(15);
        return c;
    }

    private static FormControlRecord reusableRecord() throws Exception {
        LinkedHashMap<String, String> fields = new LinkedHashMap<>();
        fields.put("username", "alice");
        fields.put("g-recaptcha-response", "GOODTOKEN");
        String url = "https://example.com/reusable";
        FormControlRecord record =
                new FormControlRecord(
                        "POST|" + url, "example.com", url, "POST", ControlFamily.VENDOR_CHALLENGE);
        record.setVendorId("recaptcha-v2");
        record.setVendorName("reCAPTCHA");
        record.setTokenField("g-recaptcha-response");
        record.setFields(fields);
        HttpMessage template =
                new HttpMessage(
                        new HttpRequestHeader("POST " + url + " HTTP/1.1\r\nHost: example.com"));
        template.getRequestHeader().setHeader("Content-Type", "application/x-www-form-urlencoded");
        template.getRequestBody().setBody(RequestMutator.encode(fields));
        record.setRequestTemplate(template);
        ResponseComparator comparator = new ResponseComparator(List.of());
        record.setHappyFingerprint(comparator.fingerprint(response(200, "{\"ok\":true}")));
        record.setBaselineSource(FormControlRecord.BaselineSource.MANUAL);
        return record;
    }

    @Test
    void runRecordStoresResultAndRaisesFindings() throws Exception {
        TokenStore tokens = new TokenStore(3);
        tokens.capture("POST|https://example.com/reusable", "GOODTOKEN", 1);
        List<String> findings = new ArrayList<>();
        TestingService service =
                new TestingService(
                        config(),
                        DetectionCatalog.loadDefault(),
                        tokens,
                        msg -> {
                            HttpMessage token = msg;
                            String t = RequestMutator.getFieldValue(token, "g-recaptcha-response");
                            HttpMessage resp =
                                    "GOODTOKEN".equals(t)
                                            ? response(200, "{\"ok\":true}")
                                            : response(403, "captcha required");
                            token.setResponseHeader(resp.getResponseHeader());
                            token.getResponseBody().setBody(resp.getResponseBody().toString());
                        },
                        (type, record, outcome) -> findings.add(type.name()));
        FormControlRecord record = reusableRecord();

        TestRunResult result = service.runRecord(record, EnumSet.allOf(TestType.class));

        assertNotNull(result);
        assertTrue(result.getFindings().contains(FindingType.TOKEN_REUSE_ACCEPTED));
        assertTrue(findings.contains("TOKEN_REUSE_ACCEPTED"));
        assertNotNull(service.getResult(record.getKey()));
        assertEquals(1, service.snapshotResults().size());
    }

    @Test
    void asyncBatchHonoursDryRunAndHostPolicy() throws Exception {
        TokenStore tokens = new TokenStore(3);
        TestingService service =
                new TestingService(
                        config(),
                        DetectionCatalog.loadDefault(),
                        tokens,
                        msg -> {
                            throw new AssertionError("dry-run/policy skip must not send requests");
                        },
                        (type, record, outcome) -> {});
        FormControlRecord record = reusableRecord();
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<TestingService.RunSummary> summary = new AtomicReference<>();
        RunPolicy policy =
                new RunPolicy(10, 10, 0, false, true, Set.of(), Set.of());
        assertTrue(
                service.startBatch(
                        List.of(record),
                        EnumSet.allOf(TestType.class),
                        policy,
                        new TestingService.BatchListener() {
                            @Override
                            public void onFinished(TestingService.RunSummary s) {
                                summary.set(s);
                                latch.countDown();
                            }
                        }));
        assertTrue(latch.await(5, TimeUnit.SECONDS));
        assertNotNull(summary.get());
        assertTrue(summary.get().isDryRun());
        assertEquals(0, summary.get().getRequestsSent());
        TestRunResult result = service.getResult(record.getKey());
        assertNotNull(result);
        assertTrue(result.getOutcomes().get(0).getSkipReason().contains("dry run"));

        FormControlRecord denied = reusableRecord();
        service.clearResults();
        CountDownLatch latch2 = new CountDownLatch(1);
        RunPolicy denyPolicy =
                new RunPolicy(10, 10, 0, false, false, Set.of("example.com"), Set.of());
        assertTrue(
                service.startBatch(
                        List.of(denied),
                        EnumSet.allOf(TestType.class),
                        denyPolicy,
                        new TestingService.BatchListener() {
                            @Override
                            public void onFinished(TestingService.RunSummary s) {
                                latch2.countDown();
                            }
                        }));
        assertTrue(latch2.await(5, TimeUnit.SECONDS));
        TestRunResult deniedResult = service.getResult(denied.getKey());
        assertNotNull(deniedResult);
        assertTrue(deniedResult.getOutcomes().get(0).getSkipReason().contains("denied"));
        assertTrue(deniedResult.getOutcomes().get(0).isSkipped());
    }
}
