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
package com.crimsonwall.crimsoncaptcha.detect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsoncaptcha.catalog.DetectionCatalog;
import java.util.List;
import org.junit.jupiter.api.Test;

class ControlFingerprinterTest {

    private final ControlFingerprinter fingerprinter =
            new ControlFingerprinter(DetectionCatalog.loadDefault());

    @Test
    void listsAllVendorsSharingACompatibilityField() {
        List<DetectionCatalog.VendorHit> owners =
                fingerprinter.tokenFieldOwners("g-recaptcha-response");
        assertTrue(owners.size() >= 3);
        assertTrue(owners.stream().anyMatch(h -> h.vendor.getId().equals("recaptcha-v2")));
        assertTrue(owners.stream().anyMatch(h -> h.vendor.getId().equals("hcaptcha")));
        assertTrue(owners.stream().anyMatch(h -> h.vendor.getId().equals("recaptcha-enterprise")));
    }

    @Test
    void resolvesLeafNamesForNestedJsonPaths() {
        assertNotNull(fingerprinter.tokenFieldOwner("data.recaptcha_token"));
        assertEquals(
                "geetest-v4", fingerprinter.tokenFieldOwner("payload.captcha_output").vendor.getId());
    }

    @Test
    void resolvesCookieCarriers() {
        assertNotNull(fingerprinter.tokenCookieOwner("aws-waf-token"));
        assertEquals("cloudflare-managed", fingerprinter.tokenCookieOwner("cf_clearance").vendor.getId());
        assertEquals(null, fingerprinter.tokenCookieOwner("JSESSIONID"));
    }
}
