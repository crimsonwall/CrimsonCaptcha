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

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The loaded detection catalog: bundled {@code detections.json} merged with an optional
 * user-supplied file (same schema; entries with the same {@code id} override the bundled ones).
 *
 * <p>Matching is intentionally cheap: compiled patterns applied case-insensitively, no
 * expensive validators, so the catalog stays viable at proxy speed.
 */
public final class DetectionCatalog {

    /** A vendor recognised in a response, plus what was recognised. */
    public static final class VendorHit {
        public final VendorDefinition vendor;
        public final String siteKey;
        public final String evidence;
        public final VendorDefinition.TestKey testKey;

        public VendorHit(
                VendorDefinition vendor, String siteKey, String evidence,
                VendorDefinition.TestKey testKey) {
            this.vendor = vendor;
            this.siteKey = siteKey;
            this.evidence = evidence;
            this.testKey = testKey;
        }

        public boolean isTestKey() {
            return testKey != null;
        }
    }

    private final Map<String, VendorDefinition> vendors = new LinkedHashMap<>();
    private final List<String> warnings = new ArrayList<>();

    private DetectionCatalog() {}

    /** Problems encountered while loading the bundled/user catalog (empty when clean). */
    public List<String> getWarnings() {
        return new ArrayList<>(warnings);
    }

    /** Loads the bundled catalog from the add-on resources. */
    public static DetectionCatalog loadDefault() {
        DetectionCatalog catalog = new DetectionCatalog();
        try (InputStream in =
                DetectionCatalog.class.getResourceAsStream(
                        "/com/crimsonwall/crimsoncaptcha/detections.json")) {
            if (in == null) {
                catalog.warnings.add("Bundled detections.json is missing from the add-on");
            } else {
                String json = new String(in.readAllBytes(), StandardCharsets.UTF_8);
                catalog.mergeJson(json, "bundled detections.json");
            }
        } catch (IOException | RuntimeException e) {
            catalog.warnings.add("Could not load bundled detections.json: " + e.getMessage());
        }
        return catalog;
    }

    /**
     * Loads the bundled catalog merged with a user-supplied catalog file. User entries with an
     * {@code id} already present override the bundled definition; others are appended.
     *
     * @param userFile path to a detections.json-format file, or {@code null} for bundled only
     */
    public static DetectionCatalog loadWithOverrides(Path userFile) {
        DetectionCatalog catalog = loadDefault();
        if (userFile != null && Files.isRegularFile(userFile)) {
            try {
                catalog.mergeJson(Files.readString(userFile, StandardCharsets.UTF_8), userFile.toString());
            } catch (IOException | RuntimeException e) {
                catalog.warnings.add(
                        "Could not load user detections file " + userFile + ": " + e.getMessage());
            }
        } else if (userFile != null) {
            catalog.warnings.add("User detections file does not exist: " + userFile);
        }
        return catalog;
    }

    private void mergeJson(String json, String source) {
        JSONObject root;
        try {
            root = new JSONObject(json);
        } catch (RuntimeException e) {
            warnings.add("Malformed JSON in " + source + ": " + e.getMessage());
            return;
        }
        JSONArray arr = root.optJSONArray("vendors");
        if (arr == null) {
            warnings.add("No 'vendors' array in " + source);
            return;
        }
        for (int i = 0; i < arr.length(); i++) {
            JSONObject v = arr.optJSONObject(i);
            if (v == null || !v.has("id")) {
                warnings.add("Skipped vendor entry #" + i + " in " + source + " (missing id)");
                continue;
            }
            try {
                VendorDefinition def = VendorDefinition.fromJson(v);
                vendors.put(def.getId(), def);
            } catch (RuntimeException e) {
                warnings.add(
                        "Skipped malformed vendor '"
                                + v.optString("id", "?")
                                + "' in "
                                + source
                                + ": "
                                + e.getMessage());
            }
        }
    }

    public List<VendorDefinition> getVendors() {
        return new ArrayList<>(vendors.values());
    }

    public Optional<VendorDefinition> byId(String id) {
        return Optional.ofNullable(vendors.get(id));
    }

    /** Finds the vendor whose response-token field name matches the given field name. */
    public Optional<VendorDefinition> matchTokenField(String fieldName) {
        for (VendorDefinition def : vendors.values()) {
            if (def.matchesTokenField(fieldName)) {
                return Optional.of(def);
            }
        }
        return Optional.empty();
    }

    /** Finds every vendor whose response-token field patterns match the given field name. */
    public List<VendorDefinition> matchTokenFields(String fieldName) {
        List<VendorDefinition> out = new ArrayList<>();
        for (VendorDefinition def : vendors.values()) {
            if (def.matchesTokenField(fieldName)) {
                out.add(def);
            }
        }
        return out;
    }

    /** Finds the vendor whose token header name matches the given request header name. */
    public Optional<VendorDefinition> matchTokenHeader(String headerName) {
        for (VendorDefinition def : vendors.values()) {
            if (def.matchesTokenHeader(headerName)) {
                return Optional.of(def);
            }
        }
        return Optional.empty();
    }

    /** Finds the vendor whose token cookie name matches the given cookie name. */
    public Optional<VendorDefinition> matchTokenCookie(String cookieName) {
        for (VendorDefinition def : vendors.values()) {
            if (def.matchesTokenCookie(cookieName)) {
                return Optional.of(def);
            }
        }
        return Optional.empty();
    }

    /**
     * Runs all vendor recognisers over a response body.
     *
     * @param body the response body (HTML, script or text)
     * @return hits for every vendor whose script/container patterns matched
     */
    public List<VendorHit> matchBody(String body) {
        List<VendorHit> hits = new ArrayList<>();
        if (body == null || body.isEmpty()) {
            return hits;
        }
        for (VendorDefinition def : vendors.values()) {
            String evidence = null;
            for (Pattern p : def.getScriptPatterns()) {
                Matcher m = p.matcher(body);
                if (m.find()) {
                    String match = m.group();
                    evidence =
                            match.length() > 120 ? match.substring(0, 120) + "..." : match;
                    break;
                }
            }
            if (evidence == null) {
                for (Pattern p : def.getIframePatterns()) {
                    Matcher m = p.matcher(body);
                    if (m.find()) {
                        String match = m.group();
                        evidence =
                                match.length() > 120 ? match.substring(0, 120) + "..." : match;
                        break;
                    }
                }
            }
            if (evidence == null) {
                continue;
            }
            Set<String> siteKeys = new LinkedHashSet<>();
            for (Pattern p : def.getSiteKeyPatterns()) {
                Matcher m = p.matcher(body);
                while (m.find() && m.groupCount() >= 1 && m.group(1) != null) {
                    siteKeys.add(m.group(1));
                }
            }
            if (siteKeys.isEmpty()) {
                hits.add(new VendorHit(def, null, evidence, null));
            } else {
                for (String siteKey : siteKeys) {
                    hits.add(new VendorHit(def, siteKey, evidence, def.testKeyFor(siteKey)));
                }
            }
        }
        return hits;
    }
}
