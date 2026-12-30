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
package com.crimsonwall.crimsoncaptcha.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

class CaptchaConfigTest {

    @Test
    void clampsNumericSettingsAndKeepsDefaults() {
        CaptchaConfig config = new CaptchaConfig();
        config.setMaxRequestsPerAction(9999);
        assertEquals(CaptchaConfig.MAX_ALLOWED_REQUESTS, config.getMaxRequestsPerAction());
        config.setMaxRequestsPerAction(0);
        assertEquals(1, config.getMaxRequestsPerAction());
        config.setPaceMillis(-5);
        assertEquals(0, config.getPaceMillis());
        config.setPaceMillis(999999);
        assertEquals(CaptchaConfig.MAX_PACE_MILLIS, config.getPaceMillis());
        config.setMaxTokensPerForm(99);
        assertEquals(10, config.getMaxTokensPerForm());
        assertTrue(config.isStopOnRateLimit());
    }

    @Test
    void invalidIdentityRegexFallsBackToDefaultPattern() {
        CaptchaConfig config = new CaptchaConfig();
        config.setIdentityFieldRegex("[unclosed");
        Pattern p = config.compiledIdentityPattern();
        assertTrue(p.matcher("username").find());
        config.setIdentityFieldRegex("  ");
        assertTrue(config.compiledIdentityPattern().matcher("email").find());
        config.setIdentityFieldRegex("(?i)user");
        assertTrue(config.compiledIdentityPattern().matcher("Username").find());
        assertFalse(config.compiledIdentityPattern().matcher("captcha").find());
    }

    @Test
    void invalidStripRegexesAreSkipped() {
        CaptchaConfig config = new CaptchaConfig();
        config.setStripRegexes(List.of("[bad", "nonce=\\d+"));
        assertEquals(1, config.compiledStripPatterns().size());
        assertEquals("abc", config.compiledStripPatterns().get(0).matcher("abc").replaceAll(""));
    }

    @Test
    void uiStateAccessorsNormaliseNulls() {
        CaptchaConfig config = new CaptchaConfig();
        config.setUiFilter(null);
        assertEquals("", config.getUiFilter());
        config.setUiPreset(null);
        assertEquals("FULL", config.getUiPreset());
        config.setUiColumnWidths(null);
        assertEquals("", config.getUiColumnWidths());
        config.setUserDetectionsPath(null);
        assertEquals("", config.getUserDetectionsPath());
    }
}
