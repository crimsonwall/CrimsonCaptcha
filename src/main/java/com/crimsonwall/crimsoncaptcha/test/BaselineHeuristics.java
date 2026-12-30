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

import java.util.regex.Pattern;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Heuristic deciding whether a proxied submission response is a genuine happy path worth adopting
 * as the oracle baseline. Kept separate from the extension so it can be unit-tested directly.
 */
public final class BaselineHeuristics {

    /** Visible failure markers that must never be mistaken for a successful submission. */
    private static final Pattern FAILURE_MARKERS =
            Pattern.compile(
                    "(?i)(invalid (?:username|password|credentials|login|token|captcha)"
                            + "|incorrect (?:username|password|credentials|token|captcha)"
                            + "|wrong (?:username|password|credentials)"
                            + "|login failed|authentication failed|bad credentials"
                            + "|access denied|unauthorized|session expired|token expired"
                            + "|captcha (?:required|failed)|verification failed)");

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

    /** True when a response shows that the server rejected the request. */
    static boolean looksRejected(HttpMessage response, ResponseFingerprint fp) {
        return fp.getStatusClass() >= 4 || fp.hasChallengeMarkers() || hasFailureSign(response);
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
