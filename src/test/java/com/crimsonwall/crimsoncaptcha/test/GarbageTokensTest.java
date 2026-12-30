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

import static org.junit.jupiter.api.Assertions.*;

import com.crimsonwall.crimsoncaptcha.catalog.TokenShape;
import java.util.Random;
import org.junit.jupiter.api.Test;

class GarbageTokensTest {

    @Test
    void base64ishShapeLooksLikeAVendorToken() {
        String token = GarbageTokens.generate(TokenShape.BASE64ISH, new Random(1));
        assertTrue(token.length() >= 200, "reCAPTCHA-shaped tokens are long");
        assertTrue(token.matches("[A-Za-z0-9_-]+"));
    }

    @Test
    void uuidShapeIsValidUuid() {
        String token = GarbageTokens.generate(TokenShape.UUID, new Random(1));
        assertTrue(token.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"));
    }

    @Test
    void hexShapeIs64HexChars() {
        assertEquals(64, GarbageTokens.generate(TokenShape.HEX, new Random(1)).length());
    }

    @Test
    void freeTextIsShort() {
        assertEquals(6, GarbageTokens.generate(TokenShape.FREE_TEXT, new Random(1)).length());
    }

    @Test
    void garbageIsRandomPerCall() {
        Random rnd = new Random(42);
        assertNotEquals(
                GarbageTokens.generate(TokenShape.HEX, rnd),
                GarbageTokens.generate(TokenShape.HEX, rnd));
    }
}
