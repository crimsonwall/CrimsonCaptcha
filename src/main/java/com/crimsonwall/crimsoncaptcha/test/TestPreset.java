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

import java.util.EnumSet;

/** Per-run probe presets selectable from the work panel. */
public enum TestPreset {
    QUICK(
            "crimsoncaptcha.preset.quick",
            EnumSet.of(
                    TestType.TOKEN_ABSENT,
                    TestType.TOKEN_EMPTY,
                    TestType.TOKEN_GARBAGE,
                    TestType.BRANCH_KNOWN,
                    TestType.BRANCH_RANDOM,
                    TestType.VERB_ALTERNATE,
                    TestType.HONEYPOT_FILLED,
                    TestType.TIME_TRAP)),
    TOKEN_LIFECYCLE(
            "crimsoncaptcha.preset.token-lifecycle",
            EnumSet.of(
                    TestType.TOKEN_ABSENT,
                    TestType.TOKEN_REPLAY,
                    TestType.TOKEN_CROSS_CONTEXT,
                    TestType.TOKEN_STALE,
                    TestType.TOKEN_FAMILY_CORRUPT,
                    TestType.TOKEN_CROSS_SESSION,
                    TestType.TOKEN_DOUBLE_USE)),
    FULL("crimsoncaptcha.preset.full", EnumSet.allOf(TestType.class));

    private final String labelKey;
    private final EnumSet<TestType> tests;

    TestPreset(String labelKey, EnumSet<TestType> tests) {
        this.labelKey = labelKey;
        this.tests = tests;
    }

    public String getLabelKey() {
        return labelKey;
    }

    public EnumSet<TestType> tests() {
        return EnumSet.copyOf(tests);
    }

    public static TestPreset fromName(String name) {
        if (name != null) {
            try {
                return valueOf(name);
            } catch (IllegalArgumentException ignored) {
                // Fall back to FULL.
            }
        }
        return FULL;
    }
}
