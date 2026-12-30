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

/** The individual probes the test engine can run against a catalogued form. */
public enum TestType {
    TOKEN_ABSENT(true),
    TOKEN_EMPTY(true),
    TOKEN_GARBAGE(true),
    TOKEN_REPLAY(true),
    TOKEN_CROSS_CONTEXT(true),
    TOKEN_STALE(true),
    TOKEN_FAMILY_CORRUPT(true),
    TOKEN_CROSS_SESSION(true),
    TOKEN_DOUBLE_USE(true),
    BRANCH_KNOWN(false),
    BRANCH_RANDOM(false),
    HONEYPOT_FILLED(false),
    TIME_TRAP(false),
    VERB_ALTERNATE(false);

    private final boolean tokenTest;

    TestType(boolean tokenTest) {
        this.tokenTest = tokenTest;
    }

    public boolean isTokenTest() {
        return tokenTest;
    }

    public String keySuffix() {
        return name().toLowerCase().replace('_', '-');
    }
}
