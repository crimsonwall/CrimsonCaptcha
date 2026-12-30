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

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class DetectionCatalogTest {

    @Test
    void loadsBundledVendors() {
        DetectionCatalog catalog = DetectionCatalog.loadDefault();
        assertTrue(catalog.getVendors().size() >= 10, "expected a populated bundled catalog");
        assertTrue(catalog.byId("recaptcha-v2").isPresent());
        assertTrue(catalog.byId("turnstile").isPresent());
        assertTrue(catalog.byId("hcaptcha").isPresent());
        assertTrue(catalog.byId("datadome").isPresent());
    }

    @Test
    void detectsRecaptchaV2Page() {
        DetectionCatalog catalog = DetectionCatalog.loadDefault();
        String html =
                "<html><head><script src='https://www.google.com/recaptcha/api.js'></script>"
                        + "</head><body><form action='/login' method='POST'>"
                        + "<div class='g-recaptcha' data-sitekey='ABC123'></div>"
                        + "</form></body></html>";
        List<DetectionCatalog.VendorHit> hits = catalog.matchBody(html);
        Optional<DetectionCatalog.VendorHit> hit =
                hits.stream().filter(h -> h.vendor.getId().equals("recaptcha-v2")).findFirst();
        assertTrue(hit.isPresent());
        assertEquals("ABC123", hit.get().siteKey);
        assertNull(hit.get().testKey);
    }

    @Test
    void flagsDocumentedTestKeys() {
        DetectionCatalog catalog = DetectionCatalog.loadDefault();
        String html =
                "<div class='cf-turnstile' data-sitekey='1x00000000000000000000AA'></div>";
        List<DetectionCatalog.VendorHit> hits = catalog.matchBody(html);
        Optional<DetectionCatalog.VendorHit> hit =
                hits.stream().filter(h -> h.vendor.getId().equals("turnstile")).findFirst();
        assertTrue(hit.isPresent());
        assertTrue(hit.get().isTestKey());
        assertEquals("PASS", hit.get().testKey.behavior);
    }

    @Test
    void matchesTokenFieldNames() {
        DetectionCatalog catalog = DetectionCatalog.loadDefault();
        assertEquals(
                "recaptcha-v2",
                catalog.matchTokenField("g-recaptcha-response").get().getId());
        assertEquals("hcaptcha", catalog.matchTokenField("h-captcha-response").get().getId());
        assertEquals("turnstile", catalog.matchTokenField("cf-turnstile-response").get().getId());
        assertTrue(catalog.matchTokenField("username").isEmpty());
    }

    @Test
    void matchesTokenHeaderNames() {
        DetectionCatalog catalog = DetectionCatalog.loadDefault();
        assertEquals("aws-waf", catalog.matchTokenHeader("x-aws-waf-token").get().getId());
        assertEquals("aws-waf", catalog.matchTokenHeader("AWS-WAF-Token").get().getId());
        assertTrue(catalog.matchTokenHeader("user-agent").isEmpty());
        assertTrue(catalog.matchTokenHeader("authorization").isEmpty());
    }

    @Test
    void derivesProbeModes() {
        DetectionCatalog catalog = DetectionCatalog.loadDefault();
        assertEquals("FORM_TOKEN", catalog.byId("recaptcha-v2").get().getProbeMode());
        assertEquals("MULTI_CARRIER", catalog.byId("aws-waf").get().getProbeMode());
        assertEquals("REPORT_ONLY", catalog.byId("akamai").get().getProbeMode());
        assertEquals("REPORT_ONLY", catalog.byId("cloudflare-managed").get().getProbeMode());
    }

    @Test
    void matchesTokenCookieNames() {
        DetectionCatalog catalog = DetectionCatalog.loadDefault();
        assertEquals("aws-waf", catalog.matchTokenCookie("aws-waf-token").get().getId());
        assertEquals("cloudflare-managed", catalog.matchTokenCookie("cf_clearance").get().getId());
        assertEquals("imperva", catalog.matchTokenCookie("incap_ses_123_456").get().getId());
        assertTrue(catalog.matchTokenCookie("sessionid").isEmpty());
    }

    @Test
    void detectsWidgetFromIframeMarkupOnly() {
        DetectionCatalog catalog = DetectionCatalog.loadDefault();
        String html =
                "<iframe src='https://www.google.com/recaptcha/api2/anchor?k=ABC123' "
                        + "title='reCAPTCHA'></iframe>";
        List<DetectionCatalog.VendorHit> hits = catalog.matchBody(html);
        assertTrue(hits.stream().anyMatch(h -> h.vendor.getId().equals("recaptcha-v2")));
        String arkose = "<iframe src='https://client-api.arkoselabs.com/fc/gc/?pkey=KEY'></iframe>";
        assertTrue(
                catalog.matchBody(arkose).stream().anyMatch(h -> h.vendor.getId().equals("arkose")));
    }

    @Test
    void bundledCatalogIsWellFormed() {
        DetectionCatalog catalog = DetectionCatalog.loadDefault();
        assertTrue(catalog.getWarnings().isEmpty(), () -> catalog.getWarnings().toString());
        assertEquals(
                catalog.getVendors().size(),
                catalog.getVendors().stream().map(VendorDefinition::getId).distinct().count());
        assertTrue(catalog.byId("recaptcha-enterprise").isPresent());
        assertTrue(catalog.byId("arkose").isPresent());
        assertTrue(catalog.byId("yandex-smartcaptcha").isPresent());
        assertTrue(catalog.byId("geetest-v4").isPresent());
        for (VendorDefinition def : catalog.getVendors()) {
            assertNotNull(def.getFamily(), def.getId());
            assertNotNull(def.getProbeMode(), def.getId());
            for (java.util.regex.Pattern p : def.getScriptPatterns()) {
                assertNotNull(p, def.getId());
            }
        }
    }

    @Test
    void reportsMalformedUserOverrideWarnings() throws Exception {
        java.nio.file.Path bad = java.nio.file.Files.createTempFile("detections-bad", ".json");
        java.nio.file.Files.writeString(bad, "{not valid json");
        DetectionCatalog catalog = DetectionCatalog.loadWithOverrides(bad);
        assertFalse(catalog.getWarnings().isEmpty());
        assertTrue(catalog.byId("recaptcha-v2").isPresent());
        java.nio.file.Files.deleteIfExists(bad);
    }

    @Test
    void detectsSiteKeyInJavaScriptBundle() {
        DetectionCatalog catalog = DetectionCatalog.loadDefault();
        // SPA bundle: the widget is configured in script, not in server-rendered markup.
        String js =
                "var el=document.getElementById('c');"
                        + "turnstile.render(el,{sitekey:'1x00000000000000000000AA'});";
        List<DetectionCatalog.VendorHit> hits = catalog.matchBody(js);
        Optional<DetectionCatalog.VendorHit> hit =
                hits.stream().filter(h -> h.vendor.getId().equals("turnstile")).findFirst();
        assertTrue(hit.isPresent());
        assertEquals("1x00000000000000000000AA", hit.get().siteKey);
        assertTrue(hit.get().isTestKey());
        assertEquals("PASS", hit.get().testKey.behavior);
    }

    @Test
    void detectsGeetestTripleFields() {
        DetectionCatalog catalog = DetectionCatalog.loadDefault();
        assertEquals("geetest", catalog.matchTokenField("geetest_challenge").get().getId());
        assertEquals("geetest", catalog.matchTokenField("geetest_validate").get().getId());
        assertEquals("geetest", catalog.matchTokenField("geetest_seccode").get().getId());
        // GeeTest v4 field set is a separate vendor definition with its own family.
        assertEquals("geetest-v4", catalog.matchTokenField("captcha_output").get().getId());
        assertEquals("geetest-v4", catalog.matchTokenField("pass_token").get().getId());
        assertEquals("geetest", catalog.matchTokenField("geetest_validate").get().getId());
    }

    @Test
    void responseJsonTokenPatternsExtendTokenFieldMatching() {
        DetectionCatalog catalog = DetectionCatalog.loadDefault();
        assertTrue(catalog.matchTokenField("turnstileToken").isPresent());
        assertEquals("turnstile", catalog.matchTokenField("turnstileToken").get().getId());
        assertEquals("hcaptcha", catalog.matchTokenField("hcaptcha_token").get().getId());
        assertFalse(catalog.byId("turnstile").get().getResponseJsonTokenPatterns().isEmpty());
    }

    @Test
    void explicitTokenFamiliesAndRegexAreParsed() {
        DetectionCatalog catalog = DetectionCatalog.loadDefault();
        VendorDefinition geetest = catalog.byId("geetest").get();
        assertNotNull(geetest.tokenFamilyFor("geetest_validate"));
        assertTrue(VendorDefinition.matchesFamily(geetest.tokenFamilyFor("geetest_challenge"), "geetest_seccode"));
        assertNotNull(geetest.getTokenRegex());
        assertTrue(geetest.getTokenRegex().matcher("abcDEF123456").matches());
        assertNotNull(catalog.byId("geetest-v4").get().tokenFamilyFor("lot_number"));
        assertNotNull(catalog.byId("hcaptcha").get().getTokenRegex());
    }

    @Test
    void userOverrideReplacesBundledDefinition() throws Exception {
        java.nio.file.Path override =
                java.nio.file.Files.createTempFile("detections", ".json");
        String json =
                "{\"vendors\":[{"
                        + "\"id\":\"recaptcha-v2\","
                        + "\"vendor\":\"Custom reCAPTCHA\","
                        + "\"family\":\"INVISIBLE_SCORE\","
                        + "\"scriptPatterns\":[\"my-custom-widget\\\\.js\"],"
                        + "\"siteKeyPatterns\":[],"
                        + "\"tokenFieldPatterns\":[\"my_token\"],"
                        + "\"testSiteKeys\":[],"
                        + "\"tokenShape\":\"FREE_TEXT\""
                        + "}]}";
        java.nio.file.Files.writeString(override, json);

        DetectionCatalog catalog = DetectionCatalog.loadWithOverrides(override);
        Optional<VendorDefinition> def = catalog.byId("recaptcha-v2");
        assertTrue(def.isPresent());
        assertEquals("Custom reCAPTCHA", def.get().getVendor());
        assertEquals(ControlFamily.INVISIBLE_SCORE, def.get().getFamily());
        assertTrue(def.get().matchesTokenField("my_token"));
        assertFalse(def.get().matchesTokenField("g-recaptcha-response"));
        // Bundled vendors are still present.
        assertTrue(catalog.byId("hcaptcha").isPresent());

        java.nio.file.Files.deleteIfExists(override);
    }

    @Test
    void skipsMalformedVendorEntries() {
        DetectionCatalog catalog = DetectionCatalog.loadDefault();
        // The bundled file is well-formed; verify a malformed merge does not throw.
        assertDoesNotThrow(
                () -> {
                    DetectionCatalog.loadWithOverrides(
                            java.nio.file.Path.of("/nonexistent/detections.json"));
                });
        assertNotNull(catalog);
    }
}
