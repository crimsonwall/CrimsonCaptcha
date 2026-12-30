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

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.Test;
import org.parosproxy.paros.control.Control.Mode;

class ModeGuardTest {

    @Test
    void safeModeBlocksEverything() {
        assertNotNull(ModeGuard.blockReason(Mode.safe, true));
        assertNotNull(ModeGuard.blockReason(Mode.safe, false));
    }

    @Test
    void protectedModeRequiresScope() {
        assertNull(ModeGuard.blockReason(Mode.protect, true));
        assertNotNull(ModeGuard.blockReason(Mode.protect, false));
    }

    @Test
    void standardAndAttackAllow() {
        assertNull(ModeGuard.blockReason(Mode.standard, false));
        assertNull(ModeGuard.blockReason(Mode.attack, false));
    }
}
