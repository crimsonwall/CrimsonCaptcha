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

import com.crimsonwall.crimsoncaptcha.catalog.ControlFamily;
import com.crimsonwall.crimsoncaptcha.catalog.DetectionCatalog;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.config.CaptchaConfig;
import com.crimsonwall.crimsoncaptcha.token.TokenStore;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;

/** Checks the URL gate and the result store of the testing service. */
class TestingServiceGateTest {

    private static final String ACTION = "https://auth.crimsonwall.com/login";

    private static FormControlRecord record() throws Exception {
        FormControlRecord record =
                new FormControlRecord(
                        "POST|" + ACTION,
                        "auth.crimsonwall.com",
                        ACTION,
                        "POST",
                        ControlFamily.VENDOR_CHALLENGE);
        record.setVendorId("recaptcha-v2");
        record.setTokenField("g-recaptcha-response");
        record.setSourcePageUrl("https://auth.crimsonwall.com/form");
        HttpMessage template =
                new HttpMessage(
                        new HttpRequestHeader(
                                "POST " + ACTION + " HTTP/1.1\r\n"
                                        + "Content-Type: application/x-www-form-urlencoded"));
        template.getRequestBody().setBody("csrf_token=CW-csrf&g-recaptcha-response=CW-tok");
        record.setRequestTemplate(template);
        return record;
    }

    @Test
    void theRefreshRequestObeysTheScope() throws Exception {
        CaptchaConfig config = new CaptchaConfig();
        config.setPaceMillis(0);
        config.setRequireScopeForRuns(true);
        List<String> urls = new ArrayList<>();
        TestingService service =
                new TestingService(
                        config,
                        DetectionCatalog.loadDefault(),
                        new TokenStore(3),
                        msg -> {
                            urls.add(msg.getRequestHeader().getURI().toString());
                            msg.setResponseHeader(new HttpResponseHeader("HTTP/1.1 403 X\r\n"));
                        },
                        (finding, record, outcome) -> {});
        // Only the action URL is in scope. The form page is not.
        service.scopeCheck = ACTION::equals;
        service.runRecord(record(), java.util.EnumSet.of(TestType.TOKEN_ABSENT));
        assertEquals(List.of(ACTION), urls);
        service.shutdown();
    }

    @Test
    void aNewSkipReasonReplacesAnOldSkipReason() throws Exception {
        TestingService service =
                new TestingService(
                        new CaptchaConfig(),
                        DetectionCatalog.loadDefault(),
                        new TokenStore(3),
                        msg -> {},
                        (finding, record, outcome) -> {});
        FormControlRecord record = record();
        service.store(record, TestRunResult.restore(record.getKey(), List.of(), 0, false));
        TestRunResult latest = TestRunResult.restore(record.getKey(), List.of(), 0, true);
        service.store(record, latest);
        assertEquals(latest, service.getResult(record.getKey()));
        TestRunResult evidence = TestRunResult.restore(record.getKey(), List.of(), 3, false);
        service.store(record, evidence);
        service.store(record, latest);
        assertEquals(evidence, service.getResult(record.getKey()));
        service.shutdown();
    }
}
