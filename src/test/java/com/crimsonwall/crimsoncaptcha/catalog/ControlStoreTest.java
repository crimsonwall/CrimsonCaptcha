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
package com.crimsonwall.crimsoncaptcha.catalog;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.util.LinkedHashMap;
import java.util.List;
import org.junit.jupiter.api.Test;

class ControlStoreTest {

    @Test
    void normalisesFragmentsQueriesCaseAndIpv6() {
        assertEquals(
                "https://example.com/login",
                ControlStore.normaliseUrl("HTTPS://Example.COM/login?x=1#frag"));
        assertEquals(
                "http://[::1]:8080/submit",
                ControlStore.normaliseUrl("http://[::1]:8080/submit?a=b#c"));
        assertEquals("::1", ControlStore.hostOf("http://[::1]:8080/submit"));
        assertEquals("example.com", ControlStore.hostOf("https://user@example.com:8443/x"));
    }

    @Test
    void passiveFormRecordDoesNotOverwriteCapturedValues() {
        ControlStore store = new ControlStore();
        FormControlRecord captured =
                new FormControlRecord(
                        "POST|https://example.com/login",
                        "example.com",
                        "https://example.com/login",
                        "POST",
                        ControlFamily.VENDOR_CHALLENGE);
        LinkedHashMap<String, String> values = new LinkedHashMap<>();
        values.put("username", "alice");
        values.put("g-recaptcha-response", "TOKEN");
        captured.setFields(values);
        store.upsert(captured);

        FormControlRecord passive =
                new FormControlRecord(
                        "POST|https://example.com/login",
                        "example.com",
                        "https://example.com/login",
                        "POST",
                        ControlFamily.VENDOR_CHALLENGE);
        LinkedHashMap<String, String> defaults = new LinkedHashMap<>();
        defaults.put("username", "");
        defaults.put("g-recaptcha-response", "");
        passive.setFields(defaults);
        store.upsert(passive);

        FormControlRecord merged = store.get("POST|https://example.com/login");
        assertNotNull(merged);
        assertEquals("alice", merged.getFields().get("username"));
        assertEquals("TOKEN", merged.getFields().get("g-recaptcha-response"));
    }

    @Test
    void allReturnsStableSortedSnapshot() {
        ControlStore store = new ControlStore();
        FormControlRecord b =
                new FormControlRecord(
                        "POST|https://b.example/x",
                        "b.example",
                        "https://b.example/x",
                        "POST",
                        ControlFamily.HONEYPOT);
        FormControlRecord a =
                new FormControlRecord(
                        "POST|https://a.example/x",
                        "a.example",
                        "https://a.example/x",
                        "POST",
                        ControlFamily.HONEYPOT);
        store.upsert(b);
        store.upsert(a);
        List<FormControlRecord> sorted = store.all();
        assertEquals("a.example", sorted.get(0).getHost());
        assertEquals("b.example", sorted.get(1).getHost());
    }
}
