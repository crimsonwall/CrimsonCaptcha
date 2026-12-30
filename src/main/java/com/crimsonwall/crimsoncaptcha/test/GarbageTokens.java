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

import com.crimsonwall.crimsoncaptcha.catalog.TokenShape;
import java.util.Random;
import java.util.UUID;

/**
 * Generates syntactically-plausible but invalid tokens per vendor shape. This probes server-side
 * validation logic only — it is not, and cannot be repurposed as, a solver.
 */
public final class GarbageTokens {

    private static final String ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    private static final String BASE64ISH = ALNUM + "_-";
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private GarbageTokens() {}

    /** Generates a garbage value for the given shape. */
    public static String generate(TokenShape shape, Random rnd) {
        switch (shape) {
            case BASE64ISH:
                return randomOf(BASE64ISH, 280, rnd);
            case UUID:
                return UUID.randomUUID().toString();
            case HEX:
                return randomOf(new String(HEX), 64, rnd);
            case FREE_TEXT:
                return randomOf(ALNUM, 6, rnd);
            case TRIPLE:
            default:
                // GeeTest-style: challenge/validate/seccode share one field shape in v1;
                // callers set the triple individually.
                return randomOf(new String(HEX), 32, rnd);
        }
    }

    private static String randomOf(String alphabet, int length, Random rnd) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append(alphabet.charAt(rnd.nextInt(alphabet.length())));
        }
        return sb.toString();
    }
}
