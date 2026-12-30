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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * One entry of the data-driven detection catalog ({@code detections.json}).
 *
 * <p>A vendor definition pairs recognisers (script/container patterns, site-key attributes,
 * response-token field names) with metadata (family, documented test keys, token shape). The
 * catalog is data so vendor drift is handled by updating the table, not the code.
 */
public final class VendorDefinition {

    /** A publicly documented test site key and its behaviour. */
    public static final class TestKey {
        public final String key;
        public final String behavior;
        public final String note;

        TestKey(String key, String behavior, String note) {
            this.key = key;
            this.behavior = behavior;
            this.note = note;
        }
    }

    private final String id;
    private final String vendor;
    private final ControlFamily family;
    private final List<Pattern> scriptPatterns;
    private final List<Pattern> iframePatterns;
    private final List<Pattern> siteKeyPatterns;
    private final List<Pattern> tokenFieldPatterns;
    private final List<Pattern> responseJsonTokenPatterns;
    private final List<List<Pattern>> tokenFamilies;
    private final List<Pattern> tokenHeaderPatterns;
    private final List<Pattern> tokenCookiePatterns;
    private final Pattern tokenRegex;
    private final Map<String, TestKey> testSiteKeys;
    private final TokenShape tokenShape;
    private final boolean reportOnly;
    private final boolean multiUseToken;
    private final String probeMode;
    private final String notes;

    private VendorDefinition(
            String id,
            String vendor,
            ControlFamily family,
            List<Pattern> scriptPatterns,
            List<Pattern> iframePatterns,
            List<Pattern> siteKeyPatterns,
            List<Pattern> tokenFieldPatterns,
            List<Pattern> responseJsonTokenPatterns,
            List<List<Pattern>> tokenFamilies,
            List<Pattern> tokenHeaderPatterns,
            List<Pattern> tokenCookiePatterns,
            Pattern tokenRegex,
            Map<String, TestKey> testSiteKeys,
            TokenShape tokenShape,
            boolean reportOnly,
            boolean multiUseToken,
            String probeMode,
            String notes) {
        this.id = id;
        this.vendor = vendor;
        this.family = family;
        this.scriptPatterns = scriptPatterns;
        this.iframePatterns = iframePatterns;
        this.siteKeyPatterns = siteKeyPatterns;
        this.tokenFieldPatterns = tokenFieldPatterns;
        this.responseJsonTokenPatterns = responseJsonTokenPatterns;
        this.tokenFamilies = tokenFamilies;
        this.tokenHeaderPatterns = tokenHeaderPatterns;
        this.tokenCookiePatterns = tokenCookiePatterns;
        this.tokenRegex = tokenRegex;
        this.testSiteKeys = testSiteKeys;
        this.tokenShape = tokenShape;
        this.reportOnly = reportOnly;
        this.multiUseToken = multiUseToken;
        this.probeMode =
                probeMode == null || probeMode.isBlank()
                        ? deriveProbeMode(
                                reportOnly, tokenFieldPatterns, tokenHeaderPatterns, tokenCookiePatterns)
                        : probeMode.trim().toUpperCase(java.util.Locale.ROOT);
        this.notes = notes;
    }

    /** Parses a vendor definition from its JSON object form. */
    public static VendorDefinition fromJson(JSONObject json) {
        Map<String, TestKey> keys = new LinkedHashMap<>();
        JSONArray testKeys = json.optJSONArray("testSiteKeys");
        if (testKeys != null) {
            for (int i = 0; i < testKeys.length(); i++) {
                JSONObject k = testKeys.optJSONObject(i);
                if (k != null && k.has("key")) {
                    keys.put(
                            k.getString("key"),
                            new TestKey(
                                    k.getString("key"),
                                    k.optString("behavior", ""),
                                    k.optString("note", "")));
                }
            }
        }

        return new VendorDefinition(
                json.getString("id"),
                json.getString("vendor"),
                ControlFamily.valueOf(json.getString("family")),
                compile(json.optJSONArray("scriptPatterns")),
                compile(json.optJSONArray("iframePatterns")),
                compile(json.optJSONArray("siteKeyPatterns")),
                compile(json.optJSONArray("tokenFieldPatterns")),
                compile(json.optJSONArray("responseJsonTokenPatterns")),
                compileFamilies(json.optJSONArray("tokenFamilies")),
                compile(json.optJSONArray("tokenHeaderPatterns")),
                compile(json.optJSONArray("tokenCookiePatterns")),
                compileOptional(json.optString("tokenRegex", "")),
                keys,
                TokenShape.valueOf(json.optString("tokenShape", "FREE_TEXT")),
                json.optBoolean("reportOnly", false),
                json.optBoolean("multiUseToken", false),
                json.optString("probeMode", ""),
                json.optString("notes", ""));
    }

    private static String deriveProbeMode(
            boolean reportOnly,
            List<Pattern> fields,
            List<Pattern> headers,
            List<Pattern> cookies) {
        if (reportOnly) {
            return "REPORT_ONLY";
        }
        boolean hasField = !fields.isEmpty();
        boolean hasHeader = !headers.isEmpty();
        boolean hasCookie = !cookies.isEmpty();
        if (hasField) {
            return hasHeader || hasCookie ? "MULTI_CARRIER" : "FORM_TOKEN";
        }
        if (hasHeader && hasCookie) {
            return "MULTI_CARRIER";
        }
        if (hasHeader) {
            return "HEADER_TOKEN";
        }
        if (hasCookie) {
            return "COOKIE_TOKEN";
        }
        return "REPORT_ONLY";
    }

    private static Pattern compileOptional(String expr) {
        if (expr == null || expr.isBlank()) {
            return null;
        }
        try {
            return Pattern.compile(expr);
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }

    private static List<List<Pattern>> compileFamilies(JSONArray arr) {
        List<List<Pattern>> out = new ArrayList<>();
        if (arr == null) {
            return out;
        }
        for (int i = 0; i < arr.length(); i++) {
            List<Pattern> family = compile(arr.optJSONArray(i));
            if (!family.isEmpty()) {
                out.add(family);
            }
        }
        return out;
    }

    private static List<Pattern> compile(JSONArray arr) {
        List<Pattern> out = new ArrayList<>();
        if (arr == null) {
            return out;
        }
        for (int i = 0; i < arr.length(); i++) {
            String expr = arr.optString(i, null);
            if (expr == null || expr.isEmpty()) {
                continue;
            }
            try {
                out.add(Pattern.compile(expr, Pattern.CASE_INSENSITIVE));
            } catch (IllegalArgumentException ignored) {
                // Skip malformed patterns rather than failing the whole catalog.
            }
        }
        return out;
    }

    public String getId() {
        return id;
    }

    public String getVendor() {
        return vendor;
    }

    public ControlFamily getFamily() {
        return family;
    }

    public List<Pattern> getScriptPatterns() {
        return scriptPatterns;
    }

    public List<Pattern> getIframePatterns() {
        return iframePatterns;
    }

    public List<Pattern> getSiteKeyPatterns() {
        return siteKeyPatterns;
    }

    public List<Pattern> getTokenFieldPatterns() {
        return tokenFieldPatterns;
    }

    /** Explicit token-field family groups (e.g. GeeTest triples/quadruples). */
    public List<Pattern> getResponseJsonTokenPatterns() {
        return responseJsonTokenPatterns;
    }

    public List<List<Pattern>> getTokenFamilies() {
        return tokenFamilies;
    }

    /** Optional format regex for token values, or {@code null} when unspecified. */
    public Pattern getTokenRegex() {
        return tokenRegex;
    }

    /**
     * Returns the explicit token family containing {@code fieldName}, or {@code null} when no
     * explicit family matches (callers fall back to all {@link #matchesTokenField} fields).
     */
    public List<Pattern> tokenFamilyFor(String fieldName) {
        if (fieldName == null || tokenFamilies.isEmpty()) {
            return null;
        }
        for (List<Pattern> family : tokenFamilies) {
            for (Pattern p : family) {
                if (p.matcher(fieldName).matches()) {
                    return family;
                }
            }
        }
        return null;
    }

    /** Whether a field name matches any pattern of one explicit family. */
    public static boolean matchesFamily(List<Pattern> family, String fieldName) {
        if (family == null || fieldName == null) {
            return false;
        }
        for (Pattern p : family) {
            if (p.matcher(fieldName).matches()) {
                return true;
            }
        }
        return false;
    }

    public List<Pattern> getTokenHeaderPatterns() {
        return tokenHeaderPatterns;
    }

    public List<Pattern> getTokenCookiePatterns() {
        return tokenCookiePatterns;
    }

    public Map<String, TestKey> getTestSiteKeys() {
        return testSiteKeys;
    }

    public TestKey testKeyFor(String siteKey) {
        return siteKey == null ? null : testSiteKeys.get(siteKey);
    }

    public TokenShape getTokenShape() {
        return tokenShape;
    }

    public boolean isReportOnly() {
        return reportOnly;
    }

    /** Whether the token is a multi-use session/clearance credential (replay/stale are expected). */
    public boolean isMultiUseToken() {
        return multiUseToken;
    }

    /** Probe capability/mode: FORM_TOKEN, HEADER_TOKEN, COOKIE_TOKEN, MULTI_CARRIER or REPORT_ONLY. */
    public String getProbeMode() {
        return probeMode;
    }

    public String getNotes() {
        return notes;
    }

    /** Whether a form field name / JSON key is this vendor's response-token field. */
    public boolean matchesTokenField(String fieldName) {
        if (fieldName == null || fieldName.isEmpty()) {
            return false;
        }
        for (Pattern p : tokenFieldPatterns) {
            if (p.matcher(fieldName).matches()) {
                return true;
            }
        }
        for (Pattern p : responseJsonTokenPatterns) {
            if (p.matcher(fieldName).matches()) {
                return true;
            }
        }
        return false;
    }

    /** Whether a request header name carries this vendor's challenge token. */
    public boolean matchesTokenHeader(String headerName) {
        if (headerName == null || headerName.isEmpty()) {
            return false;
        }
        for (Pattern p : tokenHeaderPatterns) {
            if (p.matcher(headerName).matches()) {
                return true;
            }
        }
        return false;
    }

    /** Whether a cookie name carries this vendor's challenge/clearance token. */
    public boolean matchesTokenCookie(String cookieName) {
        if (cookieName == null || cookieName.isEmpty()) {
            return false;
        }
        for (Pattern p : tokenCookiePatterns) {
            if (p.matcher(cookieName).matches()) {
                return true;
            }
        }
        return false;
    }

    @Override
    public String toString() {
        return vendor;
    }
}
