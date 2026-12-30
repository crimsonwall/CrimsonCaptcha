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
import org.junit.jupiter.api.Test;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

class CaptchaOptionsParamTest {

    @Test
    void loadsZapConfigOverridesIntoCaptchaConfig() {
        CaptchaConfig config = new CaptchaConfig();
        ZapXmlConfiguration zap = new ZapXmlConfiguration();
        zap.setProperty("crimsoncaptcha.safety.maxRequestsPerAction", 7);
        zap.setProperty("crimsoncaptcha.safety.maxRequestsPerRun", 33);
        zap.setProperty("crimsoncaptcha.safety.maxRequestsPerHost", 12);
        zap.setProperty("crimsoncaptcha.safety.hostCooldownMillis", 4500);
        zap.setProperty("crimsoncaptcha.safety.stopOnRateLimit", false);
        zap.setProperty("crimsoncaptcha.safety.requireScopeForRuns", true);
        zap.setProperty("crimsoncaptcha.test.tokenReplay", false);
        zap.setProperty("crimsoncaptcha.normalise.stripRegexes", List.of("nonce=\\d+", "ts=\\d+"));
        zap.setProperty("crimsoncaptcha.branch.identityFieldRegex", "(?i)user");
        CaptchaOptionsParam param = new CaptchaOptionsParam(config);
        param.load(zap);

        assertEquals(7, config.getMaxRequestsPerAction());
        assertEquals(33, config.getMaxRequestsPerRun());
        assertEquals(12, config.getMaxRequestsPerHost());
        assertEquals(4500, config.getHostCooldownMillis());
        assertFalse(config.isStopOnRateLimit());
        assertTrue(config.isRequireScopeForRuns());
        assertFalse(config.isTestReplay());
        assertEquals(List.of("nonce=\\d+", "ts=\\d+"), config.getStripRegexes());
        assertEquals("(?i)user", config.getIdentityFieldRegex());
    }

    @Test
    void syncWritesCurrentSettingsIntoZapConfig() {
        CaptchaConfig config = new CaptchaConfig();
        config.setMaxRequestsPerRun(77);
        config.setHostCooldownMillis(1234);
        ZapXmlConfiguration zap = new ZapXmlConfiguration();
        CaptchaOptionsParam param = new CaptchaOptionsParam(config);
        param.load(zap);
        config.setMaxRequestsPerRun(77);
        config.setHostCooldownMillis(1234);
        param.syncFromConfig();
        assertEquals(77, zap.getInt("crimsoncaptcha.safety.maxRequestsPerRun"));
        assertEquals(1234, zap.getInt("crimsoncaptcha.safety.hostCooldownMillis"));
    }
}
