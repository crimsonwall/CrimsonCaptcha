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
import static org.junit.jupiter.api.Assertions.assertNull;

import com.crimsonwall.crimsoncaptcha.catalog.ControlFamily;
import com.crimsonwall.crimsoncaptcha.catalog.DetectionCatalog;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.config.CaptchaConfig;
import com.crimsonwall.crimsoncaptcha.test.CaptchaTestEngine;
import com.crimsonwall.crimsoncaptcha.test.ResponseComparator;
import com.crimsonwall.crimsoncaptcha.test.TestType;
import com.crimsonwall.crimsoncaptcha.token.TokenStore;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.zaproxy.zap.ZAP;
import org.zaproxy.zap.eventBus.Event;
import org.zaproxy.zap.eventBus.EventConsumer;

/** A run that ends after the unload publishes no event. */
class UnloadEventTest {

    // A report-only control gives one outcome without any request.
    private static void run() {
        CaptchaConfig config = new CaptchaConfig();
        FormControlRecord record =
                new FormControlRecord(
                        "CW-key",
                        "crimsonwall.com",
                        "https://crimsonwall.com/CW-form",
                        "POST",
                        ControlFamily.values()[0]);
        record.setReportOnly(true);
        new CaptchaTestEngine(
                        config,
                        DetectionCatalog.loadWithOverrides(null),
                        new TokenStore(1),
                        message -> {},
                        new ResponseComparator(config.compiledStripPatterns()))
                .run(record, EnumSet.of(TestType.TOKEN_ABSENT));
    }

    @Test
    void runThatEndsAfterUnloadPublishesNothing() throws Exception {
        List<Event> events = new ArrayList<>();
        EventConsumer consumer = events::add;
        ZAP.getEventBus().registerConsumer(consumer, "crimson.captcha");
        try {
            CaptchaTestEngine.openEvents();
            // The first run shows that the events arrive.
            run();
            assertEquals(1, events.size());
            new ExtensionCrimsonCaptcha().unload();
            run();
            // The bus drops the consumer with the publisher. Thus, check the publisher itself.
            assertNull(publisher());
        } finally {
            ZAP.getEventBus().unregisterConsumer(consumer);
            CaptchaTestEngine.openEvents();
        }
    }

    // Reads the publisher that CoverageEvents registered. It is null when there is none.
    private static Object publisher() throws Exception {
        Field field = CoverageEvents.class.getDeclaredField("publisher");
        field.setAccessible(true);
        return field.get(null);
    }
}
