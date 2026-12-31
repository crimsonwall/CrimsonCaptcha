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

import com.crimsonwall.crimsoncaptcha.catalog.ControlStore;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import net.htmlparser.jericho.Element;
import net.htmlparser.jericho.HTMLElementName;
import net.htmlparser.jericho.Source;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Heuristic deciding whether a proxied submission response is a genuine happy path worth adopting
 * as the oracle baseline. Kept separate from the extension so it can be unit-tested directly.
 */
public final class BaselineHeuristics {

    /** Visible failure markers that must never be mistaken for a successful submission. */
    private static final Pattern FAILURE_MARKERS =
            Pattern.compile(
                    "(?i)(invalid (?:username|password|credentials|login|token|(?:re|h)?captcha)"
                            + "|incorrect (?:username|password|credentials|token|(?:re|h)?captcha)"
                            + "|wrong (?:username|password|credentials)"
                            + "|login failed|authentication failed|bad credentials"
                            + "|access denied|unauthorized|session expired|token expired"
                            + "|(?:re|h)?captcha (?:required|failed)|verification failed"
                            + "|already (?:registered|taken|in use|exists)"
                            + "|please (?:try again|prove|tick|correct the)"
                            + "|(?:field|e-?mail|name|username|password) is (?:required|invalid))");

    private static final Pattern ERROR_LOCATION =
            Pattern.compile("(?i)(?:error|fail|denied)");

    private BaselineHeuristics() {}

    /** True when a response looks like an accepted submission rather than an error/challenge. */
    public static boolean looksSuccessful(HttpMessage response, ResponseFingerprint fp) {
        if (response == null
                || response.getResponseHeader() == null
                || response.getResponseHeader().isEmpty()
                || fp == null) {
            return false;
        }
        int statusClass = fp.getStatusClass();
        if (statusClass != 2 && statusClass != 3) {
            return false;
        }
        int status = response.getResponseHeader().getStatusCode();
        if (status == 429 || status == 503) {
            return false;
        }
        if (fp.hasChallengeMarkers()) {
            return false;
        }
        return !hasFailureSign(response);
    }

    /**
     * True when the response again holds the submitted form. Such a page is often a validation
     * error, so it must not become an automatic baseline.
     */
    public static boolean showsFormAgain(HttpMessage response, FormControlRecord record) {
        if (response == null || record == null || response.getResponseBody() == null) {
            return false;
        }
        Source source = new Source(response.getResponseBody().toString());
        source.fullSequentialParse();
        for (Element form : source.getAllElements(HTMLElementName.FORM)) {
            // A form with the token field is the guarded form, also with another action.
            if (record.getTokenField() != null) {
                for (Element child : form.getChildElements()) {
                    if (holdsName(child, record.getTokenField())) {
                        return true;
                    }
                }
            }
            String method = form.getAttributeValue("method");
            if (!record.getMethod().equalsIgnoreCase(method == null ? "GET" : method.trim())) {
                continue;
            }
            String action = form.getAttributeValue("action");
            try {
                String base = response.getRequestHeader().getURI().toString();
                String target =
                        action == null || action.isBlank()
                                ? base
                                : java.net.URI.create(base).resolve(action.trim()).toString();
                if (ControlStore.normaliseUrl(target)
                        .equals(ControlStore.normaliseUrl(record.getActionUrl()))) {
                    return true;
                }
            } catch (RuntimeException e) {
                // The action is not a valid URI. It cannot be compared.
            }
        }
        return false;
    }

    // True when the element or one of its descendants has this name.
    private static boolean holdsName(Element element, String name) {
        if (name.equals(element.getAttributeValue("name"))) {
            return true;
        }
        for (Element child : element.getChildElements()) {
            if (holdsName(child, name)) {
                return true;
            }
        }
        return false;
    }

    /**
     * True when a response shows that the server rejected the request. A phrase that the happy
     * page also has is not a sign of rejection.
     */
    static boolean looksRejected(
            HttpMessage response, ResponseFingerprint fp, ResponseFingerprint happy) {
        if (fp.getStatusClass() >= 4) {
            return true;
        }
        // An old saved baseline does not list its phrases. Do not guess.
        if (happy != null && happy.hasChallengeMarkers() && happy.getSigns().isEmpty()) {
            return false;
        }
        Set<String> found = signs(response);
        if (happy != null) {
            found.removeAll(happy.getSigns());
        }
        return !found.isEmpty();
    }

    /** Returns the failure and challenge phrases of the visible text and the redirect. */
    static Set<String> signs(HttpMessage response) {
        Set<String> found = new LinkedHashSet<>();
        String body =
                response.getResponseBody() == null ? "" : response.getResponseBody().toString();
        String visible = VisibleText.of(body);
        for (Pattern pattern :
                new Pattern[] {ResponseComparator.CHALLENGE_MARKERS, FAILURE_MARKERS}) {
            Matcher matcher = pattern.matcher(visible);
            while (matcher.find()) {
                found.add(matcher.group());
            }
        }
        String location = response.getResponseHeader().getHeader("Location");
        if (location != null && ERROR_LOCATION.matcher(location).find()) {
            found.add("error redirect");
        }
        return found;
    }

    // Checks the visible text and the redirect target for failure words.
    private static boolean hasFailureSign(HttpMessage response) {
        String body =
                response.getResponseBody() == null ? "" : response.getResponseBody().toString();
        if (FAILURE_MARKERS.matcher(VisibleText.of(body)).find()) {
            return true;
        }
        String location = response.getResponseHeader().getHeader("Location");
        return location != null && ERROR_LOCATION.matcher(location).find();
    }
}
