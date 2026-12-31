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
package com.crimsonwall.crimsoncaptcha.detect;

import static org.junit.jupiter.api.Assertions.*;

import com.crimsonwall.crimsoncaptcha.detect.FormParser.ParsedForm;
import java.util.List;
import org.junit.jupiter.api.Test;

class FormParserTest {

    private static final String RECAPTCHA_FORM =
            "<html><body>"
                    + "<form action='/login' method='post'>"
                    + "<input type='text' name='username' value=''>"
                    + "<input type='password' name='password' value=''>"
                    + "<input type='hidden' name='csrf_token' value='abc123'>"
                    + "<textarea class='g-recaptcha-response' name='g-recaptcha-response'></textarea>"
                    + "<input type='submit' name='go' value='Sign in'>"
                    + "</form></body></html>";

    @Test
    void parsesFieldsAndSkipsSubmitControls() {
        List<ParsedForm> forms = FormParser.parse(RECAPTCHA_FORM, "https://example.com/page");
        assertEquals(1, forms.size());
        ParsedForm form = forms.get(0);
        assertEquals("POST", form.method);
        assertEquals("https://example.com/login", form.actionUrl);
        assertTrue(form.fields.containsKey("username"));
        assertTrue(form.fields.containsKey("csrf_token"));
        assertTrue(form.fields.containsKey("g-recaptcha-response"));
        assertFalse(form.fields.containsKey("go"), "submit controls must be skipped");
    }

    @Test
    void resolvesRelativeAndEmptyActions() {
        List<ParsedForm> forms =
                FormParser.parse(
                        "<form action='submit.php'></form><form></form>",
                        "https://example.com/app/index.html");
        assertEquals(2, forms.size());
        assertEquals("https://example.com/app/submit.php", forms.get(0).actionUrl);
        assertEquals("https://example.com/app/index.html", forms.get(1).actionUrl);
        assertEquals("GET", forms.get(0).method, "missing method defaults to GET");
    }

    @Test
    void flagsEmptyHiddenHoneypot() {
        String html =
                "<form action='/register' method='post'>"
                        + "<input type='hidden' name='email_hp' value=''>"
                        + "<input type='text' name='username'>"
                        + "</form>";
        ParsedForm form = FormParser.parse(html, "https://example.com").get(0);
        assertEquals(List.of("email_hp"), form.honeypotFields);
        assertFalse(form.fields.containsKey("email_hp"), "honeypots are excluded from replay fields");
    }

    @Test
    void flagsCssHiddenInputHoneypot() {
        String html =
                "<form action='/register' method='post'>"
                        + "<input type='text' name='website' style='display:none' value=''>"
                        + "</form>";
        ParsedForm form = FormParser.parse(html, "https://example.com").get(0);
        assertEquals(List.of("website"), form.honeypotFields);
    }

    @Test
    void populatedHiddenEmailIsNotAHoneypot() {
        String html =
                "<form action='/profile' method='post'>"
                        + "<input type='hidden' name='email' value='user@example.com'>"
                        + "</form>";
        ParsedForm form = FormParser.parse(html, "https://example.com").get(0);
        assertTrue(form.honeypotFields.isEmpty());
        assertEquals("user@example.com", form.fields.get("email"));
    }

    @Test
    void flagsEpochTimeTrap() {
        String html =
                "<form action='/signup' method='post'>"
                        + "<input type='hidden' name='form_time' value='1758000000'>"
                        + "</form>";
        ParsedForm form = FormParser.parse(html, "https://example.com").get(0);
        assertEquals(List.of("form_time"), form.timeTrapFields);
    }

    @Test
    void nonNumericTimeNamedFieldIsNotATrap() {
        String html =
                "<form action='/x' method='post'>"
                        + "<input type='hidden' name='form_time' value='not-a-number'>"
                        + "</form>";
        ParsedForm form = FormParser.parse(html, "https://example.com").get(0);
        assertTrue(form.timeTrapFields.isEmpty());
    }

    @Test
    void flagsAriaAndAncestorHiddenHoneypots() {
        String html =
                "<form action='/register' method='post'>"
                        + "<div style='display:none'><input type='text' name='website' value=''></div>"
                        + "<div aria-hidden='true'><input type='text' name='email_hp' value=''></div>"
                        + "<input type='text' name='phone' aria-hidden='true' value=''>"
                        + "<input type='text' name='hp_field' hidden value=''>"
                        + "<textarea name='url' style='visibility:hidden'></textarea>"
                        + "<select name='company' class='sr-only'><option value='x'>x</option></select>"
                        + "<input type='text' name='username'>"
                        + "</form>";
        ParsedForm form = FormParser.parse(html, "https://example.com").get(0);
        assertEquals(
                List.of("website", "email_hp", "phone", "hp_field", "company", "url"),
                form.honeypotFields);
        assertTrue(form.fields.containsKey("username"));
    }

    @Test
    void flagsCssHiddenTimeTrap() {
        String html =
                "<form action='/signup' method='post'>"
                        + "<input type='text' name='form_time' value='1758000000' style='display:none'>"
                        + "</form>";
        ParsedForm form = FormParser.parse(html, "https://example.com").get(0);
        assertEquals(List.of("form_time"), form.timeTrapFields);
    }

    @Test
    void multipartIsFlagged() {
        String html =
                "<form action='/upload' method='post'"
                        + " enctype='multipart/form-data'><input type='text' name='q'></form>";
        ParsedForm form = FormParser.parse(html, "https://example.com").get(0);
        assertTrue(form.multipart);
    }

    @Test
    void realHiddenFieldsAreNotHoneypots() {
        String html =
                "<form method=post action=/a>"
                        + "<input type=hidden name=email_verified>"
                        + "<input type=hidden name=referrer_url>"
                        + "<input type=hidden name=continue_url>"
                        + "<input type=hidden name=trap_door_id>"
                        + "<input type=hidden name=contact_email>"
                        + "</form>";
        ParsedForm form = FormParser.parse(html, "https://crimsonwall.com").get(0);
        assertEquals(List.of("contact_email"), form.honeypotFields);
    }
}
