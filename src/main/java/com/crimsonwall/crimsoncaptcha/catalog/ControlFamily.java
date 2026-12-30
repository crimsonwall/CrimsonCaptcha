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

/** Anti-automation control families recognised by CrimsonCaptcha. */
public enum ControlFamily {
    VENDOR_CHALLENGE("Vendor challenge"),
    INVISIBLE_SCORE("Invisible score-based"),
    EDGE_INTERSTITIAL("Edge interstitial"),
    PUZZLE("Interactive puzzle"),
    SELF_HOSTED_IMAGE("Self-hosted image"),
    ARITHMETIC("Arithmetic/question"),
    PROOF_OF_WORK("Proof-of-work"),
    HONEYPOT("Honeypot"),
    TIME_TRAP("Time trap"),
    NONCE_TRAP("Single-use nonce"),
    BEHAVIOURAL("Behavioural");

    private final String display;

    ControlFamily(String display) {
        this.display = display;
    }

    public String getDisplay() {
        return display;
    }
}
