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
package com.crimsonwall.crimsoncaptcha.scan;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

/** Checks the clean-up of a site key from a page. */
class SiteKeyTest {

    @Test
    void aChallengeUrlKeepsItsQuery() {
        assertEquals(
                "/altcha?max=1&v=2", CrimsonCaptchaPassiveScanner.cleanSiteKey("/altcha?max=1&v=2"));
        assertEquals("CWkey", CrimsonCaptchaPassiveScanner.cleanSiteKey("CW<\">key"));
    }
}
