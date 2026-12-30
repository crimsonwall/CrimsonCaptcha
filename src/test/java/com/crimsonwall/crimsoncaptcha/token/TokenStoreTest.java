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
package com.crimsonwall.crimsoncaptcha.token;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.LinkedHashMap;
import org.junit.jupiter.api.Test;

class TokenStoreTest {

    @Test
    void storesCoherentTokenFamiliesAndBoundsPerForm() {
        TokenStore store = new TokenStore(2);
        LinkedHashMap<String, String> tuple = new LinkedHashMap<>();
        tuple.put("geetest_challenge", "A");
        tuple.put("geetest_validate", "B");
        store.capture("POST|https://example.com/x", "A", tuple, 7);

        CapturedToken latest = store.latest("POST|https://example.com/x");
        assertEquals("A", latest.getValue());
        assertEquals("B", latest.getFieldValues().get("geetest_validate"));
        assertEquals(7, latest.getHistoryId());

        store.capture("POST|https://example.com/x", "C", 8);
        store.capture("POST|https://example.com/x", "D", 9);
        assertEquals(2, store.countFor("POST|https://example.com/x"));
        assertEquals("D", store.latest("POST|https://example.com/x").getValue());
        assertNull(store.olderThan("POST|https://example.com/x", 60_000));
    }

    @Test
    void archivesCurrentTokensForCrossSessionProbes() {
        TokenStore store = new TokenStore(3);
        store.capture("POST|https://example.com/x", "TOKEN1", 1);
        store.archiveCurrentSession();
        assertNull(store.latest("POST|https://example.com/x"));
        CapturedToken prev = store.latestFromPreviousSession("POST|https://example.com/x");
        assertEquals("TOKEN1", prev.getValue());
        store.capture("POST|https://example.com/x", "TOKEN2", 2);
        assertEquals("TOKEN2", store.latest("POST|https://example.com/x").getValue());
        assertEquals("TOKEN1", store.latestFromPreviousSession("POST|https://example.com/x").getValue());
        store.clear();
        assertNull(store.latestFromPreviousSession("POST|https://example.com/x"));
    }
}
