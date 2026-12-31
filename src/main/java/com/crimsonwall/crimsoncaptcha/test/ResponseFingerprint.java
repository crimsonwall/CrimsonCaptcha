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

import java.util.Collection;
import java.util.Objects;
import java.util.Set;

/**
 * Normalised fingerprint of an HTTP response, used by the state-diff/branch-difference oracle.
 *
 * <p>Two fingerprints are equal when status class, redirect class and the hash of the
 * volatile-masked body match — i.e. when the responses are indistinguishable after
 * normalisation. Equality ignores volatile headers and masked values by construction.
 */
public final class ResponseFingerprint {

    public enum RedirectClass {
        NONE,
        SAME_PATH,
        OTHER
    }

    public static final ResponseFingerprint NONE =
            new ResponseFingerprint(0, RedirectClass.NONE, "", false, "");

    private final int statusClass;
    private final RedirectClass redirect;
    private final String bodyHash;
    private final boolean challengeMarkers;
    private final String contentType;
    private final String redirectTarget;

    // The failure and challenge phrases of the page. Equality does not use them.
    private Set<String> signs = Set.of();

    public ResponseFingerprint(
            int statusClass, RedirectClass redirect, String bodyHash, boolean challengeMarkers) {
        this(statusClass, redirect, bodyHash, challengeMarkers, "");
    }

    public ResponseFingerprint(
            int statusClass,
            RedirectClass redirect,
            String bodyHash,
            boolean challengeMarkers,
            String contentType) {
        this(statusClass, redirect, bodyHash, challengeMarkers, contentType, "");
    }

    public ResponseFingerprint(
            int statusClass,
            RedirectClass redirect,
            String bodyHash,
            boolean challengeMarkers,
            String contentType,
            String redirectTarget) {
        this.redirectTarget = redirectTarget == null ? "" : redirectTarget;
        this.statusClass = statusClass;
        this.redirect = redirect;
        this.bodyHash = bodyHash == null ? "" : bodyHash;
        this.challengeMarkers = challengeMarkers;
        this.contentType = contentType == null ? "" : contentType;
    }

    /** Returns a copy that holds the failure and challenge phrases of the page. */
    public ResponseFingerprint withSigns(Collection<String> found) {
        ResponseFingerprint copy =
                new ResponseFingerprint(
                        statusClass,
                        redirect,
                        bodyHash,
                        challengeMarkers,
                        contentType,
                        redirectTarget);
        copy.signs = found == null ? Set.of() : Set.copyOf(found);
        return copy;
    }

    /** The failure and challenge phrases. Old saved baselines have none. */
    public Set<String> getSigns() {
        return signs;
    }

    public int getStatusClass() {
        return statusClass;
    }

    public RedirectClass getRedirect() {
        return redirect;
    }

    public String getBodyHash() {
        return bodyHash;
    }

    /** Normalised redirect target (path and query). Empty when there is no redirect. */
    public String getRedirectTarget() {
        return redirectTarget;
    }

    public boolean hasChallengeMarkers() {
        return challengeMarkers;
    }

    /** Media type only (parameters such as charset stripped, lower-cased). */
    public String getContentType() {
        return contentType;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof ResponseFingerprint)) {
            return false;
        }
        ResponseFingerprint that = (ResponseFingerprint) o;
        return statusClass == that.statusClass
                && redirect == that.redirect
                && bodyHash.equals(that.bodyHash)
                && contentType.equals(that.contentType)
                && redirectTarget.equals(that.redirectTarget);
    }

    @Override
    public int hashCode() {
        return Objects.hash(statusClass, redirect, bodyHash, contentType, redirectTarget);
    }

    @Override
    public String toString() {
        return "HTTP "
                + statusClass
                + "xx, redirect="
                + redirect
                + ", challengeMarkers="
                + challengeMarkers
                + ", bodyHash="
                + (bodyHash.isEmpty() ? "-" : bodyHash.substring(0, Math.min(12, bodyHash.length())));
    }
}
