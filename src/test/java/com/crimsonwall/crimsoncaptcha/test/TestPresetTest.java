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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.EnumSet;
import org.junit.jupiter.api.Test;

class TestPresetTest {

    @Test
    void quickCoversVerificationAndStructuralProbesOnly() {
        EnumSet<TestType> quick = TestPreset.QUICK.tests();
        assertTrue(quick.contains(TestType.TOKEN_ABSENT));
        assertTrue(quick.contains(TestType.TOKEN_GARBAGE));
        assertTrue(quick.contains(TestType.BRANCH_KNOWN));
        assertTrue(quick.contains(TestType.VERB_ALTERNATE));
        assertTrue(quick.contains(TestType.HONEYPOT_FILLED));
        assertTrue(quick.contains(TestType.TIME_TRAP));
        assertFalse(quick.contains(TestType.TOKEN_REPLAY));
        assertFalse(quick.contains(TestType.TOKEN_STALE));
    }

    @Test
    void tokenLifecycleCoversCapturedTokenTests() {
        EnumSet<TestType> lifecycle = TestPreset.TOKEN_LIFECYCLE.tests();
        assertTrue(lifecycle.contains(TestType.TOKEN_ABSENT));
        assertTrue(lifecycle.contains(TestType.TOKEN_REPLAY));
        assertTrue(lifecycle.contains(TestType.TOKEN_CROSS_CONTEXT));
        assertTrue(lifecycle.contains(TestType.TOKEN_STALE));
        assertTrue(lifecycle.contains(TestType.TOKEN_DOUBLE_USE));
        assertFalse(lifecycle.contains(TestType.TOKEN_GARBAGE));
    }

    @Test
    void fullIsAllAndUnknownNamesFallBackToFull() {
        assertEquals(EnumSet.allOf(TestType.class), TestPreset.FULL.tests());
        assertEquals(TestPreset.FULL, TestPreset.fromName("does-not-exist"));
        assertEquals(TestPreset.QUICK, TestPreset.fromName("QUICK"));
    }
}
