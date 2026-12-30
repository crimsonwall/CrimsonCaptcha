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

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Formatter;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import org.parosproxy.paros.network.HttpMessage;

/**
 * The state-diff / branch-difference oracle: an HTTP status code is not evidence of what the
 * server did, so responses are normalised (volatile fields stripped, whitespace canonicalised)
 * before comparison, and verdicts are expressed relative to the challenged-path baseline.
 */
public final class ResponseComparator {

    /** Oracle verdict for one probe response. */
    public enum Verdict {
        MATCHES_HAPPY,
        MATCHES_BLOCKED,
        DISTINCT,
        POSSIBLE_BYPASS,
        INCONCLUSIVE
    }

    private static final Pattern CSRF_LIKE =
            Pattern.compile(
                    "(?i)(csrf[_-]?(?:token|key)|authenticity[_-]?token|_token|_xsrf"
                            + "|x-csrf-token|requestverificationtoken|anti[_-]?forgery[^\"'=:\\s]*)"
                            + "[\"'\\s=:>]+([^&\"'<>\\s]{6,})");

    private static final Pattern ISO_TIMESTAMP =
            Pattern.compile("\\d{4}-\\d{2}-\\d{2}T[\\d:.]+(?:Z|[+-]\\d{2}:?\\d{2})?");

    private static final Pattern EPOCH_SECONDS =
            Pattern.compile("\\b1[5-9]\\d{8}\\b");

    private static final Pattern EPOCH_MILLIS =
            Pattern.compile("\\b1[5-9]\\d{11,12}\\b");

    private static final Pattern UUID =
            Pattern.compile(
                    "\\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\\b");

    /**
     * Long opaque tokens: at least 32 chars, mixing letters and digits (or long hex runs). Short or
     * plain-word identifiers are deliberately left alone so meaningful content is not masked.
     */
    private static final Pattern LONG_TOKEN =
            Pattern.compile(
                    "(?<![A-Za-z0-9+/_-])"
                            + "(?=[A-Za-z0-9+/_-]*[0-9])(?=[A-Za-z0-9+/_-]*[A-Za-z])"
                            + "[A-Za-z0-9+/_-]{32,}"
                            + "(?![A-Za-z0-9+/_-])");

    private static final Pattern LONG_HEX =
            Pattern.compile("\\b[0-9a-fA-F]{32,}\\b");

    private static final Pattern CHALLENGE_MARKERS =
            Pattern.compile(
                    "(?i)(captcha|recaptcha|hcaptcha|turnstile|challenge|are you a robot"
                            + "|verify you are human|verification failed|verification required"
                            + "|captcha required|complete the captcha|too many (?:requests|attempts)"
                            + "|rate limit|request blocked|access denied|security check)");

    private final List<Pattern> extraStrips;

    public ResponseComparator(List<Pattern> extraStrips) {
        this.extraStrips = extraStrips == null ? List.of() : extraStrips;
    }

    /** Fingerprints a response (message without response yields {@link ResponseFingerprint#NONE}). */
    public ResponseFingerprint fingerprint(HttpMessage msg) {
        if (msg == null
                || msg.getResponseHeader() == null
                || msg.getResponseHeader().isEmpty()) {
            return ResponseFingerprint.NONE;
        }
        int code = msg.getResponseHeader().getStatusCode();
        int statusClass = Math.max(1, Math.min(5, code / 100));
        ResponseFingerprint.RedirectClass redirect = redirectClass(msg);

        String body = msg.getResponseBody() == null ? "" : msg.getResponseBody().toString();
        String masked = normaliseBody(body);
        boolean markers = CHALLENGE_MARKERS.matcher(body).find();
        String contentType = mediaType(msg.getResponseHeader().getHeader("Content-Type"));
        return new ResponseFingerprint(
                statusClass, redirect, sha256(masked), markers, contentType);
    }

    private static String mediaType(String contentType) {
        if (contentType == null) {
            return "";
        }
        int semi = contentType.indexOf(';');
        String type = semi < 0 ? contentType : contentType.substring(0, semi);
        return type.trim().toLowerCase(Locale.ROOT);
    }

    private static ResponseFingerprint.RedirectClass redirectClass(HttpMessage msg) {
        String location = msg.getResponseHeader().getHeader("Location");
        if (location == null || location.isEmpty()) {
            return ResponseFingerprint.RedirectClass.NONE;
        }
        try {
            URI base = URI.create(msg.getRequestHeader().getURI().toString());
            URI target = base.resolve(location.trim());
            String requestPath = normalisePath(base.getPath());
            String targetPath = normalisePath(target.getPath());
            String baseHost = base.getHost();
            String targetHost = target.getHost();
            if (baseHost != null
                    && targetHost != null
                    && !baseHost.equalsIgnoreCase(targetHost)) {
                return ResponseFingerprint.RedirectClass.OTHER;
            }
            return targetPath.equalsIgnoreCase(requestPath)
                    ? ResponseFingerprint.RedirectClass.SAME_PATH
                    : ResponseFingerprint.RedirectClass.OTHER;
        } catch (RuntimeException e) {
            String requestPath = fallbackPath(msg.getRequestHeader().getURI().toString());
            String locationPath = fallbackPath(location);
            return locationPath.equalsIgnoreCase(requestPath)
                    ? ResponseFingerprint.RedirectClass.SAME_PATH
                    : ResponseFingerprint.RedirectClass.OTHER;
        }
    }

    private static String normalisePath(String path) {
        if (path == null || path.isEmpty()) {
            return "/";
        }
        return path.length() > 1 && path.endsWith("/") ? path.substring(0, path.length() - 1) : path;
    }

    private static String fallbackPath(String uri) {
        if (uri == null) {
            return "";
        }
        int scheme = uri.indexOf("://");
        int start = scheme < 0 ? 0 : uri.indexOf('/', scheme + 3);
        if (start < 0) {
            return "/";
        }
        int cut = uri.indexOf('?', start);
        String path = cut < 0 ? uri.substring(start) : uri.substring(start, cut);
        int hash = path.indexOf('#');
        if (hash >= 0) {
            path = path.substring(0, hash);
        }
        return path.isEmpty() ? "/" : path;
    }

    /**
     * Masks volatile values and canonicalises whitespace so two renderings of the same logical
     * response compare equal.
     */
    public String normaliseBody(String body) {
        if (body == null || body.isEmpty()) {
            return "";
        }
        String out = body;
        for (Pattern p : extraStrips) {
            out = p.matcher(out).replaceAll("");
        }
        out = CSRF_LIKE.matcher(out).replaceAll("$1=<V>");
        out = ISO_TIMESTAMP.matcher(out).replaceAll("<TS>");
        out = EPOCH_MILLIS.matcher(out).replaceAll("<E>");
        out = EPOCH_SECONDS.matcher(out).replaceAll("<E>");
        out = UUID.matcher(out).replaceAll("<U>");
        out = LONG_TOKEN.matcher(out).replaceAll("<T>");
        out = LONG_HEX.matcher(out).replaceAll("<T>");
        return out.replaceAll("\\s+", " ").trim();
    }

    /**
     * Classifies a probe response against the happy-path and challenged-path baselines.
     *
     * @param test fingerprint of the probe response
     * @param happy fingerprint of the genuine response (may be {@code null} when the form was
     *     never successfully submitted through the proxy)
     * @param blocked fingerprint of the absent-token baseline response
     */
    public Verdict classify(
            ResponseFingerprint test, ResponseFingerprint happy, ResponseFingerprint blocked) {
        if (test == null || test == ResponseFingerprint.NONE) {
            return Verdict.INCONCLUSIVE;
        }
        if (happy != null
                && blocked != null
                && happy.equals(blocked)
                && test.equals(happy)) {
            // The two baselines are indistinguishable — the oracle cannot separate them.
            return Verdict.INCONCLUSIVE;
        }
        if (happy != null && test.equals(happy)) {
            return Verdict.MATCHES_HAPPY;
        }
        if (blocked != null && test.equals(blocked)) {
            return Verdict.MATCHES_BLOCKED;
        }
        if (happy == null) {
            // No happy baseline: a 2xx without challenge markers is a possible bypass only.
            if (!test.hasChallengeMarkers() && test.getStatusClass() == 2) {
                return Verdict.POSSIBLE_BYPASS;
            }
            return Verdict.INCONCLUSIVE;
        }
        return Verdict.DISTINCT;
    }

    /** Whether two fingerprints differ on information-bearing dimensions. */
    public boolean diverges(ResponseFingerprint a, ResponseFingerprint b) {
        return a != null && b != null && !a.equals(b) && a != ResponseFingerprint.NONE && b != ResponseFingerprint.NONE;
    }

    private static String sha256(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
            try (Formatter fmt = new Formatter()) {
                for (byte b : digest) {
                    fmt.format("%02x", b);
                }
                return fmt.toString();
            }
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 is guaranteed by the JVM spec.
            return String.valueOf(input.hashCode());
        }
    }
}
