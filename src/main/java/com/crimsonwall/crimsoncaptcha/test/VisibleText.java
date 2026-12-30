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

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Extracts the text that a user can see from a response body. Marker checks use this text, so that
 * widget scripts and class names do not count. The scan is linear, so hostile input is safe.
 */
final class VisibleText {

    // Widget vendors require this notice on normal pages. It is not a challenge.
    private static final Pattern VENDOR_NOTICE =
            Pattern.compile("(?i)protected by (?:re|h)?captcha");

    private static final String[] HIDDEN_ELEMENTS = {"script", "style", "template", "noscript"};

    private VisibleText() {}

    static String of(String body) {
        if (body == null || body.isEmpty()) {
            return "";
        }
        // ASCII lower-case keeps the same length as the input.
        StringBuilder lowerBuilder = new StringBuilder(body);
        for (int i = 0; i < lowerBuilder.length(); i++) {
            char c = lowerBuilder.charAt(i);
            if (c >= 'A' && c <= 'Z') {
                lowerBuilder.setCharAt(i, (char) (c + 32));
            }
        }
        String lower = lowerBuilder.toString();
        StringBuilder out = new StringBuilder(body.length());
        int i = 0;
        int length = body.length();
        while (i < length) {
            char c = body.charAt(i);
            if (c != '<' || !startsTag(body, i + 1)) {
                out.append(c);
                i++;
                continue;
            }
            if (body.startsWith("<!--", i)) {
                int end = body.indexOf("-->", i + 4);
                i = end < 0 ? length : end + 3;
                continue;
            }
            int end = tagEnd(body, i + 1);
            if (end < 0) {
                // The tag has no end. Keep the rest as text.
                out.append(body, i, length);
                break;
            }
            for (String name : HIDDEN_ELEMENTS) {
                if (lower.startsWith(name, i + 1) && !isNameChar(lower, i + 1 + name.length())) {
                    int close = lower.indexOf("</" + name, end);
                    int closeEnd = close < 0 ? -1 : body.indexOf('>', close);
                    end = closeEnd < 0 ? length - 1 : closeEnd;
                    break;
                }
            }
            out.append(' ');
            i = end + 1;
        }
        return VENDOR_NOTICE.matcher(out).replaceAll("").toLowerCase(Locale.ROOT);
    }

    private static boolean startsTag(String s, int i) {
        if (i >= s.length()) {
            return false;
        }
        char c = s.charAt(i);
        return Character.isLetter(c) || c == '/' || c == '!';
    }

    private static boolean isNameChar(String s, int i) {
        return i < s.length() && (Character.isLetterOrDigit(s.charAt(i)) || s.charAt(i) == '-');
    }

    // Finds the closing bracket of a tag. A bracket inside a quoted value does not count.
    private static int tagEnd(String s, int from) {
        char quote = 0;
        for (int i = from; i < s.length(); i++) {
            char c = s.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                }
            } else if (c == '>') {
                return i;
            } else if ((c == '"' || c == '\'') && s.charAt(i - 1) == '=') {
                quote = c;
            }
        }
        return -1;
    }
}
