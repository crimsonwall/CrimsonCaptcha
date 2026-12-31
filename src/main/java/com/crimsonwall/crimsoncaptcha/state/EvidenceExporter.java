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
package com.crimsonwall.crimsoncaptcha.state;

import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.config.CaptchaConfig;
import com.crimsonwall.crimsoncaptcha.test.TestOutcome;
import com.crimsonwall.crimsoncaptcha.test.TestRunResult;
import com.crimsonwall.crimsoncaptcha.token.CapturedToken;
import com.crimsonwall.crimsoncaptcha.token.TokenStore;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Versioned, report-grade evidence export shared by the panel and automation callers. Sensitive
 * headers and captured token values are redacted by default.
 */
public final class EvidenceExporter {

    public static final int SCHEMA_VERSION = 2;
    public static final String PLUGIN_NAME = "CrimsonCaptcha";
    public static final String PLUGIN_VERSION = "0.1.0";

    private static final Pattern SENSITIVE_HEADER =
            Pattern.compile(
                    "(?im)^([^:\\r\\n]*(?:cookie|authorization|api[-_]?key|auth[-_]?token"
                            + "|csrf[-_]?token|waf[-_]?token|session)[^:\\r\\n]*\\s*:\\s*).*$");

    /** Names of fields whose values must never leave the tool. */
    private static final String SECRET_NAME =
            "(?:pass(?:word|wd|phrase)?|pwd|secret|token|csrf|xsrf|session|sess_?id|(?<![a-z])sid"
                    + "|(?<![a-z])otp|one[-_]?time|totp|(?<![a-z])mfa|(?<![a-z])pin(?![a-z])"
                    + "|api[-_]?key|auth|cvv|(?<![a-z])code(?![a-z]))";

    private static final Pattern SECRET_FIELD = Pattern.compile("(?i)" + SECRET_NAME);

    // Token fields of CAPTCHA widgets. These values are not credentials of the user.
    private static final Pattern CHALLENGE_FIELD =
            Pattern.compile("(?i)(captcha|turnstile|smart-token|fc-token|cap-token|altcha)");

    /** True when a header or field name holds a credential. */
    static boolean isSecretName(String name) {
        return !CHALLENGE_FIELD.matcher(name).find() && SECRET_FIELD.matcher(name).find();
    }

    /** True when a header line holds a credential. */
    static boolean isSecretHeader(String line) {
        int colon = line.indexOf(':');
        return colon > 0
                && (SENSITIVE_HEADER.matcher(line).find()
                        || isSecretName(line.substring(0, colon)));
    }

    // A name=value pair in a query string or a form body. The lengths have limits.
    private static final Pattern SECRET_PAIR =
            Pattern.compile(
                    "(?i)((?<![^?&;\\s\"'])[^=&?#;\\s\"'<>]{0,80}?"
                            + SECRET_NAME
                            + "[^=&?#;\\s\"'<>]{0,80}=)([^&\\s\"'<>#]++)");

    // A JSON member. The possessive loop prevents a deep recursion on long strings.
    private static final Pattern SECRET_JSON =
            Pattern.compile(
                    "(?i)(\"[^\"\\\\]{0,80}?"
                            + SECRET_NAME
                            + "[^\"\\\\]{0,80}\"\\s*:\\s*)(\"(?:[^\"\\\\]++|\\\\.)*+\"?|[0-9]+)");

    // A multipart part: the value follows the empty line after the part headers.
    private static final Pattern SECRET_PART =
            Pattern.compile(
                    "(?i)(name=\"[^\"]{0,80}?"
                            + SECRET_NAME
                            + "[^\"]{0,80}\"[^\r\n]{0,200}\r?\n(?:[^\r\n]{1,200}\r?\n){0,4}\r?\n)([^\r\n]++)");

    private static final Pattern INPUT_TAG = Pattern.compile("(?i)<input\\b[^<>]{0,1000}>");

    private static final Pattern SECRET_INPUT =
            Pattern.compile("(?i)name\\s*=\\s*[\"']?[^\"'<>\\s]{0,80}?" + SECRET_NAME);

    private static final Pattern VALUE_ATTRIBUTE =
            Pattern.compile("(?i)(value\\s*=\\s*)(\"[^\"]*\"|'[^']*'|[^\\s>]+)");

    private EvidenceExporter() {}

    public static String toJson(
            List<FormControlRecord> records,
            Map<String, TestRunResult> results,
            TokenStore tokenStore,
            CaptchaConfig config) {
        JSONObject root = new JSONObject();
        root.put("schemaVersion", SCHEMA_VERSION);
        root.put("plugin", PLUGIN_NAME);
        root.put("pluginVersion", PLUGIN_VERSION);
        root.put("exportedAt", Instant.now().toString());

        if (config != null) {
            JSONObject cfg = new JSONObject();
            cfg.put("maxRequestsPerAction", config.getMaxRequestsPerAction());
            cfg.put("maxRequestsPerRun", config.getMaxRequestsPerRun());
            cfg.put("maxRequestsPerHost", config.getMaxRequestsPerHost());
            cfg.put("paceMillis", config.getPaceMillis());
            cfg.put("hostCooldownMillis", config.getHostCooldownMillis());
            cfg.put("stopOnRateLimit", config.isStopOnRateLimit());
            cfg.put("requireScopeForRuns", config.isRequireScopeForRuns());
            cfg.put("staleThresholdSeconds", config.getStaleThresholdSeconds());
            root.put("config", cfg);
        }

        List<String> secrets = tokenValues(tokenStore);
        Map<String, List<CapturedToken>> tokensByForm =
                tokenStore == null ? Map.of() : tokenStore.snapshot();

        JSONArray recArr = new JSONArray();
        if (records != null) {
            for (FormControlRecord record : records) {
                JSONObject o = new JSONObject();
                o.put("key", record.getKey());
                o.put("host", record.getHost());
                o.put("action", record.getActionUrl());
                o.put("method", record.getMethod());
                o.put("vendorId", record.getVendorId());
                o.put("vendor", record.getVendorName());
                o.put("family", record.getFamily() == null ? "" : record.getFamily().name());
                o.put("siteKey", record.getSiteKey() == null ? "" : record.getSiteKey());
                o.put("tokenField", record.getTokenField() == null ? "" : record.getTokenField());
                o.put("tokenHeader", record.getTokenHeader() == null ? "" : record.getTokenHeader());
                o.put("tokenCookie", record.getTokenCookie() == null ? "" : record.getTokenCookie());
                o.put("bodyType", record.getBodyType().name());
                o.put("reportOnly", record.isReportOnly());
                o.put("honeypotFields", record.getHoneypotFields());
                o.put("timeTrapFields", record.getTimeTrapFields());
                o.put("findings", record.getFindings());
                o.put("triageStatus", record.getTriageStatus().name());
                o.put("triageNote", record.getTriageNote());
                o.put("lastTested", record.getLastTested());
                o.put("lastTestSummary", record.getLastTestSummary());
                o.put("previousLastTestSummary", record.getPreviousLastTestSummary());
                o.put("previousFindings", record.getPreviousFindings());

                JSONObject baseline = new JSONObject();
                baseline.put("ready", record.getHappyFingerprint() != null);
                baseline.put(
                        "source",
                        record.getBaselineSource() == null ? "" : record.getBaselineSource().name());
                baseline.put("capturedAt", record.getBaselineCapturedAt());
                baseline.put("historyId", record.getBaselineHistoryId());
                if (record.getHappyFingerprint() != null) {
                    baseline.put("statusClass", record.getHappyFingerprint().getStatusClass());
                    baseline.put(
                            "redirect", record.getHappyFingerprint().getRedirect().name());
                    baseline.put(
                            "challengeMarkers",
                            record.getHappyFingerprint().hasChallengeMarkers());
                    baseline.put("contentType", record.getHappyFingerprint().getContentType());
                }
                o.put("baseline", baseline);
                JSONArray baselineHistory = new JSONArray();
                for (com.crimsonwall.crimsoncaptcha.catalog.BaselineSnapshot snap :
                        record.getBaselineHistory()) {
                    JSONObject so = new JSONObject();
                    so.put("source", snap.getSource().name());
                    so.put("capturedAt", snap.getCapturedAt());
                    so.put("historyId", snap.getHistoryId());
                    so.put("statusClass", snap.getStatusClass());
                    so.put("redirect", snap.getRedirect().name());
                    so.put("challengeMarkers", snap.hasChallengeMarkers());
                    so.put("contentType", snap.getContentType());
                    baselineHistory.put(so);
                }
                o.put("baselineHistory", baselineHistory);

                JSONArray tokens = new JSONArray();
                for (CapturedToken t : tokensByForm.getOrDefault(record.getKey(), List.of())) {
                    JSONObject to = new JSONObject();
                    to.put("sourceHistoryId", t.getHistoryId());
                    to.put("capturedAt", t.getTimestamp());
                    to.put("ageSeconds", Math.max(0, t.ageMs() / 1000L));
                    to.put("tokenPreview", maskToken(t.getValue(), secrets));
                    to.put(
                            "fieldNames",
                            new JSONArray(new ArrayList<>(t.getFieldValues().keySet())));
                    tokens.put(to);
                }
                o.put("capturedTokens", tokens);

                TestRunResult result = results == null ? null : results.get(record.getKey());
                if (result != null) {
                    JSONArray outs = new JSONArray();
                    for (TestOutcome outcome : result.getOutcomes()) {
                        JSONObject oo = new JSONObject();
                        oo.put("test", outcome.getTestType().name());
                        oo.put("label", redactText(outcome.getLabel(), secrets));
                        oo.put("skipped", outcome.isSkipped());
                        if (outcome.isSkipped()) {
                            oo.put("reason", outcome.getSkipReason());
                        } else {
                            oo.put(
                                    "verdict",
                                    outcome.getVerdict() == null
                                            ? ""
                                            : outcome.getVerdict().name());
                            oo.put("request", redactText(outcome.getRequestSummary(), secrets));
                            oo.put("response", outcome.getResponseSummary());
                            oo.put("note", outcome.getNote());
                            oo.put(
                                    "requestHeaders",
                                    redactText(
                                            redactHeaders(outcome.getRequestHeaders()), secrets));
                            oo.put(
                                    "responseHeaders",
                                    redactText(
                                            redactHeaders(outcome.getResponseHeaders()), secrets));
                            oo.put(
                                    "requestBody",
                                    redactText(outcome.getRequestBodySnippet(), secrets));
                            oo.put(
                                    "responseBody",
                                    redactText(outcome.getResponseBodySnippet(), secrets));
                        }
                        if (outcome.getFinding() != null) {
                            oo.put("finding", outcome.getFinding().name());
                        }
                        outs.put(oo);
                    }
                    o.put("outcomes", outs);
                    o.put("requestsSent", result.getRequestsSent());
                    o.put("volumeCapped", result.isVolumeCapped());
                    o.put("summary", result.summary());
                }
                recArr.put(o);
            }
        }
        root.put("records", recArr);
        return root.toString(2);
    }

    /** Masks sensitive header values (cookies, auth, csrf, API keys, edge tokens). */
    public static String redactHeaders(String headers) {
        if (headers == null || headers.isEmpty()) {
            return "";
        }
        return SENSITIVE_HEADER.matcher(headers).replaceAll("$1<redacted>");
    }

    /** Replaces known captured token values and common token params in a text snippet. */
    public static String redactText(String text, Collection<String> secrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String out = text;
        if (secrets != null) {
            for (String secret : secrets) {
                if (secret != null && secret.length() >= 6) {
                    out = out.replace(secret, "<redacted-token>");
                }
            }
        }
        // Mask common token-bearing form/JSON values even if the token was not captured.
        out =
                out.replaceAll(
                        "(?i)([\"']?(?:g-recaptcha-response|h-captcha-response|cf-turnstile-response|"
                                + "frc-captcha-response|captcha|smart-token|fc-token|"
                                + "mcaptcha__token|cap-token|procaptcha-response|altcha|"
                                + "recaptcha_token|recaptchaToken|data\\.recaptcha_token)"
                                + "[\"']?\\s*[=:]\\s*[\"']?)([^&\"'\\s<>,}]+)",
                        "$1<redacted-token>");
        out = SECRET_PAIR.matcher(out).replaceAll("$1<redacted>");
        out = SECRET_JSON.matcher(out).replaceAll("$1\"<redacted>\"");
        out = SECRET_PART.matcher(out).replaceAll("$1<redacted>");
        return redactInputs(out);
    }

    // Masks the value of a secret HTML input, such as a CSRF field.
    private static String redactInputs(String text) {
        Matcher tags = INPUT_TAG.matcher(text);
        StringBuilder out = new StringBuilder();
        while (tags.find()) {
            String tag = tags.group();
            if (SECRET_INPUT.matcher(tag).find()) {
                tag = VALUE_ATTRIBUTE.matcher(tag).replaceAll("$1\"<redacted>\"");
            }
            tags.appendReplacement(out, Matcher.quoteReplacement(tag));
        }
        tags.appendTail(out);
        return out.toString();
    }

    private static List<String> tokenValues(TokenStore tokenStore) {
        List<String> out = new ArrayList<>();
        if (tokenStore == null) {
            return out;
        }
        for (List<CapturedToken> list : tokenStore.snapshot().values()) {
            for (CapturedToken t : list) {
                out.add(t.getValue());
                out.addAll(t.getFieldValues().values());
            }
        }
        return out;
    }

    private static String maskToken(String value, Collection<String> secrets) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        if (value.length() <= 8) {
            return "<redacted-token>";
        }
        return value.substring(0, 4) + "…<redacted-token>";
    }
}
