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

import com.crimsonwall.crimsoncaptcha.catalog.VendorDefinition;
import com.crimsonwall.crimsoncaptcha.catalog.DetectionCatalog;
import com.crimsonwall.crimsoncaptcha.alert.FindingType;
import com.crimsonwall.crimsoncaptcha.catalog.ControlFamily;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.test.ResponseComparator.Verdict;
import com.crimsonwall.crimsoncaptcha.test.RequestMutator;
import com.crimsonwall.crimsoncaptcha.test.ResponseFingerprint;
import com.crimsonwall.crimsoncaptcha.test.TestOutcome;
import com.crimsonwall.crimsoncaptcha.test.TestRunResult;
import com.crimsonwall.crimsoncaptcha.test.TestType;
import com.crimsonwall.crimsoncaptcha.token.CapturedToken;
import com.crimsonwall.crimsoncaptcha.token.TokenStore;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.Set;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.json.JSONArray;
import org.json.JSONObject;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;

/**
 * JSON persistence for the per-session catalogue, captured tokens and panel outcomes so a tester
 * returning to a saved ZAP session finds their previous results instead of an empty panel.
 */
public final class SessionStateStore {

    private static final Logger LOGGER = LogManager.getLogger(SessionStateStore.class);
    private static final int VERSION = 1;

    private SessionStateStore() {}

    /** Loaded state ready to be applied to the live stores. */
    public static final class Snapshot {
        public final List<FormControlRecord> records = new ArrayList<>();
        public final List<CapturedToken> tokens = new ArrayList<>();
        public final Map<String, TestRunResult> results = new LinkedHashMap<>();
    }

    // "author" and "passenger" contain "auth" and "pass". "authorization" still matches.
    private static final Pattern BENIGN_WORD =
            Pattern.compile("(?i)(author(?![iz])|passengers?|passage|compass|bypass)");

    // One field name inside a header or a body.
    private static final Pattern WORD = Pattern.compile("[A-Za-z0-9_-]+");

    // Loads the bundled vendor table one time.
    private static final class BundledCatalog {
        private static final DetectionCatalog INSTANCE = DetectionCatalog.loadDefault();
    }

    private static final Pattern PASSWORD_NAME =
            Pattern.compile("(?i)(pass(?:word|wd|phrase)?|pwd|secret)");

    private static final Pattern CREDENTIAL_HEADER =
            Pattern.compile("(?im)^(?:cookie|authorization|proxy-authorization|[^:\\r\\n]*api[-_]?key)\\s*:");

    public static String toJson(
            List<FormControlRecord> records,
            TokenStore tokenStore,
            Map<String, TestRunResult> results) {
        JSONObject root = new JSONObject();
        root.put("version", VERSION);
        JSONArray recArr = new JSONArray();
        if (records != null) {
            for (FormControlRecord record : records) {
                recArr.put(recordToJson(record));
            }
        }
        root.put("records", recArr);

        JSONArray tokenArr = new JSONArray();
        if (tokenStore != null) {
            for (Map.Entry<String, List<CapturedToken>> e : tokenStore.snapshot().entrySet()) {
                for (CapturedToken token : e.getValue()) {
                    tokenArr.put(tokenToJson(token));
                }
            }
        }
        root.put("tokens", tokenArr);

        JSONObject resultsObj = new JSONObject();
        if (results != null) {
            for (Map.Entry<String, TestRunResult> e : results.entrySet()) {
                resultsObj.put(e.getKey(), resultToJson(e.getValue()));
            }
        }
        root.put("results", resultsObj);
        return root.toString(2);
    }

    public static void save(
            Path file,
            List<FormControlRecord> records,
            TokenStore tokenStore,
            Map<String, TestRunResult> results)
            throws IOException {
        // Do not make a file for an empty state. An existing file still gets the change.
        boolean empty =
                (records == null || records.isEmpty()) && (results == null || results.isEmpty());
        if (empty && !Files.exists(file)) {
            return;
        }
        // The automatic state file must not hold cookies, authorization or passwords.
        String json = withoutSecrets(toJson(records, tokenStore, results));
        if (file.getParent() != null) {
            Files.createDirectories(file.getParent());
        }
        write(file, json);
    }

    private static void write(Path file, String json) throws IOException {
        Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
        // Only the owner can read the file.
        Files.deleteIfExists(tmp);
        Files.createFile(tmp);
        tmp.toFile().setReadable(false, false);
        tmp.toFile().setReadable(true, true);
        tmp.toFile().setWritable(false, false);
        tmp.toFile().setWritable(true, true);
        Files.writeString(tmp, json, StandardCharsets.UTF_8);
        try {
            Files.move(
                    tmp,
                    file,
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /**
     * Cleans old per-session state files. The newest files stay as they are.
     *
     * <p>An older file without records and results is deleted. Another older file only loses its
     * captured tokens. Catalogue, findings, triage notes and baselines stay.
     *
     * @param dir the directory that holds the {@code session-*.json} files
     * @param keep the number of newest files to keep unchanged (at least 1)
     */
    public static void pruneOldSessions(Path dir, int keep) {
        pruneOldSessions(dir, keep, null);
    }

    /** Cleans old state files, but never the file {@code current}. */
    public static void pruneOldSessions(Path dir, int keep, Path current) {
        if (dir == null || !Files.isDirectory(dir)) {
            return;
        }
        int limit = Math.max(1, keep);
        List<Path> files = new ArrayList<>();
        try (java.util.stream.Stream<Path> stream = Files.list(dir)) {
            stream.filter(SessionStateStore::isSessionFile).forEach(files::add);
        } catch (IOException e) {
            return;
        }
        if (files.size() <= limit) {
            return;
        }
        // Sort by last change time. The oldest files come first.
        files.sort(java.util.Comparator.comparingLong(SessionStateStore::lastModified));
        for (int i = 0; i < files.size() - limit; i++) {
            if (!files.get(i).equals(current)) {
                pruneFile(files.get(i));
            }
        }
    }

    private static void pruneFile(Path file) {
        try {
            JSONObject root = new JSONObject(Files.readString(file, StandardCharsets.UTF_8));
            // A newer format can hold data that this code does not know.
            if (root.optInt("version", VERSION) != VERSION) {
                return;
            }
            JSONArray records = root.optJSONArray("records");
            JSONObject results = root.optJSONObject("results");
            if ((records == null || records.isEmpty())
                    && (results == null || results.isEmpty())) {
                Files.deleteIfExists(file);
                return;
            }
            JSONArray tokens = root.optJSONArray("tokens");
            if (tokens != null && !tokens.isEmpty()) {
                // Keep the file age, so the order of the files does not change.
                java.nio.file.attribute.FileTime changed = Files.getLastModifiedTime(file);
                root.put("tokens", new JSONArray());
                write(file, root.toString(2));
                Files.setLastModifiedTime(file, changed);
            }
        } catch (IOException | org.json.JSONException e) {
            // Leave a file that cannot be read. It can hold tester data.
            LOGGER.debug("Could not clean {}", file, e);
        }
    }

    private static boolean isSessionFile(Path path) {
        String name = path.getFileName().toString();
        return name.startsWith("session-") && name.endsWith(".json");
    }

    private static long lastModified(Path path) {
        try {
            return Files.getLastModifiedTime(path).toMillis();
        } catch (IOException e) {
            return 0L;
        }
    }

    private static String withoutSecrets(String json) {
        JSONObject root = new JSONObject(json);
        JSONArray records = root.getJSONArray("records");
        for (int i = 0; i < records.length(); i++) {
            JSONObject record = records.getJSONObject(i);
            boolean removed = false;
            String tokenField = record.optString("tokenField");
            String tokenHeader = record.optString("tokenHeader");
            VendorDefinition vendor =
                    BundledCatalog.INSTANCE.byId(record.optString("vendorId")).orElse(null);
            JSONObject fields = record.optJSONObject("fields");
            if (fields != null) {
                for (String name : fields.keySet().toArray(new String[0])) {
                    if (isCredentialField(name, tokenField, vendor) && !fields.optString(name).isEmpty()) {
                        fields.put(name, "");
                        removed = true;
                    }
                }
            }
            JSONObject template = record.optJSONObject("requestTemplate");
            if (template != null) {
                String header = template.optString("header");
                String body = template.optString("body");
                if (removed
                        || CREDENTIAL_HEADER.matcher(header).find()
                        || PASSWORD_NAME.matcher(plainText(body, vendor)).find()
                        || PASSWORD_NAME.matcher(plainText(header, vendor)).find()
                        || holdsCredential(header, body, tokenField, tokenHeader, vendor)) {
                    // A part of a request cannot be replayed. Drop all of it.
                    record.remove("requestTemplate");
                    removed = true;
                }
            }
            if (removed) {
                record.put("needsCapture", true);
            }
        }
        JSONObject results = root.getJSONObject("results");
        for (String key : results.keySet()) {
            redactStrings(results.get(key));
        }
        return root.toString(2);
    }

    // The challenge tokens of the form are not credentials.
    // A vendor can use more than one token field, for example GeeTest.
    private static boolean isCredentialField(
            String name, String tokenField, VendorDefinition vendor) {
        if (vendor != null && vendor.matchesTokenField(name.substring(name.lastIndexOf('.') + 1))) {
            return false;
        }
        String plain = plainText(name, null);
        return PASSWORD_NAME.matcher(plain).find()
                || (!name.equals(tokenField) && EvidenceExporter.isSecretName(plain));
    }

    // Removes usual words that only look like a credential name, and the vendor token names.
    private static String plainText(String text, VendorDefinition vendor) {
        String out = BENIGN_WORD.matcher(text).replaceAll("_");
        if (vendor == null) {
            return out;
        }
        Matcher name = WORD.matcher(out);
        StringBuilder kept = new StringBuilder();
        while (name.find()) {
            String word = vendor.matchesTokenField(name.group()) ? "_" : name.group();
            name.appendReplacement(kept, Matcher.quoteReplacement(word));
        }
        return name.appendTail(kept).toString();
    }

    // Checks header names, query names and body field names of a saved request.
    private static boolean holdsCredential(
            String header,
            String body,
            String tokenField,
            String tokenHeader,
            VendorDefinition vendor) {
        for (String line : header.split("\r?\n")) {
            int colon = line.indexOf(':');
            boolean token =
                    colon > 0 && line.substring(0, colon).trim().equalsIgnoreCase(tokenHeader);
            // The first line is the request line, not a header.
            if (!token && !line.contains(" HTTP/") && EvidenceExporter.isSecretHeader(line)) {
                return true;
            }
        }
        try {
            HttpMessage msg = new HttpMessage(new HttpRequestHeader(header));
            msg.getRequestBody().setBody(body);
            List<String> names = new ArrayList<>(RequestMutator.fieldNames(msg));
            String query = msg.getRequestHeader().getURI().getEscapedQuery();
            if (query != null) {
                names.addAll(RequestMutator.parseQuery(query).keySet());
            }
            return names.stream()
                    .anyMatch(name -> isCredentialField(name, tokenField, vendor));
        } catch (Exception e) {
            // A request that cannot be read cannot be checked. Do not save it.
            return true;
        }
    }

    // Redacts every text value of a stored test result.
    private static void redactStrings(Object node) {
        if (node instanceof JSONObject) {
            JSONObject object = (JSONObject) node;
            for (String name : object.keySet().toArray(new String[0])) {
                Object value = object.get(name);
                if (value instanceof String) {
                    object.put(
                            name,
                            EvidenceExporter.redactText(
                                    EvidenceExporter.redactHeaders((String) value), List.of()));
                } else {
                    redactStrings(value);
                }
            }
        } else if (node instanceof JSONArray) {
            for (Object value : (JSONArray) node) {
                redactStrings(value);
            }
        }
    }

    /** Parses a portable run-bundle JSON string into a snapshot. */
    public static Snapshot parse(String json) {
        Snapshot snapshot = new Snapshot();
        if (json == null || json.isBlank()) {
            return snapshot;
        }
        try {
            JSONObject root = new JSONObject(json);
            if (root.optInt("version", 0) != VERSION) {
                LOGGER.warn("Ignoring Crimson Captcha session state with unsupported version");
                return snapshot;
            }
            JSONArray recArr = root.optJSONArray("records");
            if (recArr != null) {
                for (int i = 0; i < recArr.length(); i++) {
                    JSONObject o = recArr.optJSONObject(i);
                    if (o == null) {
                        continue;
                    }
                    try {
                        snapshot.records.add(recordFromJson(o));
                    } catch (RuntimeException e) {
                        LOGGER.debug("Skipping malformed persisted record", e);
                    }
                }
            }
            JSONArray tokenArr = root.optJSONArray("tokens");
            if (tokenArr != null) {
                for (int i = 0; i < tokenArr.length(); i++) {
                    JSONObject o = tokenArr.optJSONObject(i);
                    if (o == null) {
                        continue;
                    }
                    try {
                        snapshot.tokens.add(tokenFromJson(o));
                    } catch (RuntimeException e) {
                        LOGGER.debug("Skipping malformed persisted token", e);
                    }
                }
            }
            JSONObject resultsObj = root.optJSONObject("results");
            if (resultsObj != null) {
                for (String key : resultsObj.keySet()) {
                    JSONObject o = resultsObj.optJSONObject(key);
                    if (o == null) {
                        continue;
                    }
                    try {
                        snapshot.results.put(key, resultFromJson(key, o));
                    } catch (RuntimeException e) {
                        LOGGER.debug("Skipping malformed persisted result for {}", key, e);
                    }
                }
            }
        } catch (Exception e) {
            LOGGER.warn("Could not parse Crimson Captcha run bundle: {}", e.getMessage());
        }
        return snapshot;
    }

    public static Snapshot load(Path file) {
        if (file == null || !Files.isRegularFile(file)) {
            return new Snapshot();
        }
        try {
            return parse(Files.readString(file, StandardCharsets.UTF_8));
        } catch (Exception e) {
            LOGGER.warn(
                    "Could not load Crimson Captcha session state from {}: {}",
                    file,
                    e.getMessage());
            return new Snapshot();
        }
    }

    // --- records -------------------------------------------------------------

    private static JSONObject recordToJson(FormControlRecord r) {
        JSONObject o = new JSONObject();
        o.put("key", r.getKey());
        o.put("host", r.getHost());
        o.put("actionUrl", r.getActionUrl());
        o.put("method", r.getMethod());
        o.put("family", r.getFamily() == null ? "" : r.getFamily().name());
        o.put("vendorId", r.getVendorId());
        o.put("vendorName", r.getVendorName());
        o.put("siteKey", r.getSiteKey() == null ? "" : r.getSiteKey());
        o.put("tokenField", r.getTokenField() == null ? "" : r.getTokenField());
        o.put("tokenHeader", r.getTokenHeader() == null ? "" : r.getTokenHeader());
        o.put("tokenCookie", r.getTokenCookie() == null ? "" : r.getTokenCookie());
        o.put("evidence", r.getEvidence());
        o.put("reportOnly", r.isReportOnly());
        o.put("needsCapture", r.isNeedsCapture());
        o.put("sourceHistoryId", r.getSourceHistoryId());
        o.put("sourcePageUrl", r.getSourcePageUrl() == null ? "" : r.getSourcePageUrl());
        o.put("bodyType", r.getBodyType().name());
        o.put("lastTested", r.getLastTested());
        o.put("lastTestSummary", r.getLastTestSummary());
        o.put("previousLastTestSummary", r.getPreviousLastTestSummary());
        o.put("previousFindings", new JSONArray(r.getPreviousFindings()));
        o.put("triageStatus", r.getTriageStatus().name());
        o.put("triageNote", r.getTriageNote());
        o.put("baselineSource", r.getBaselineSource() == null ? "" : r.getBaselineSource().name());
        o.put("baselineCapturedAt", r.getBaselineCapturedAt());
        o.put("baselineHistoryId", r.getBaselineHistoryId());
        JSONObject fields = new JSONObject();
        for (Map.Entry<String, String> e : r.getFields().entrySet()) {
            fields.put(e.getKey(), e.getValue() == null ? "" : e.getValue());
        }
        o.put("fields", fields);
        o.put("honeypotFields", new JSONArray(r.getHoneypotFields()));
        o.put("timeTrapFields", new JSONArray(r.getTimeTrapFields()));
        o.put("findings", new JSONArray(new LinkedHashSet<>(r.getFindings())));
        JSONArray baselineHistory = new JSONArray();
        for (com.crimsonwall.crimsoncaptcha.catalog.BaselineSnapshot snap : r.getBaselineHistory()) {
            JSONObject so = new JSONObject();
            so.put("source", snap.getSource().name());
            so.put("capturedAt", snap.getCapturedAt());
            so.put("historyId", snap.getHistoryId());
            so.put("statusClass", snap.getStatusClass());
            so.put("redirect", snap.getRedirect().name());
            so.put("bodyHash", snap.getBodyHash());
            so.put("challengeMarkers", snap.hasChallengeMarkers());
            so.put("contentType", snap.getContentType());
            baselineHistory.put(so);
        }
        o.put("baselineHistory", baselineHistory);
        ResponseFingerprint fp = r.getHappyFingerprint();
        if (fp != null) {
            JSONObject f = new JSONObject();
            f.put("statusClass", fp.getStatusClass());
            f.put("redirect", fp.getRedirect().name());
            f.put("bodyHash", fp.getBodyHash());
            f.put("challengeMarkers", fp.hasChallengeMarkers());
            f.put("contentType", fp.getContentType());
            f.put("redirectTarget", fp.getRedirectTarget());
            f.put("signs", new JSONArray(fp.getSigns()));
            o.put("happyFingerprint", f);
        }
        HttpMessage template = r.getRequestTemplate();
        if (template != null && template.getRequestHeader() != null) {
            JSONObject t = new JSONObject();
            t.put("header", template.getRequestHeader().toString());
            t.put("body", template.getRequestBody() == null ? "" : template.getRequestBody().toString());
            o.put("requestTemplate", t);
        }
        return o;
    }

    private static FormControlRecord recordFromJson(JSONObject o) {
        ControlFamily family = null;
        String fam = o.optString("family", "");
        if (!fam.isEmpty()) {
            try {
                family = ControlFamily.valueOf(fam);
            } catch (IllegalArgumentException ignored) {
                // Leave null; callers guard display of family.
            }
        }
        FormControlRecord r =
                new FormControlRecord(
                        o.getString("key"),
                        o.getString("host"),
                        o.getString("actionUrl"),
                        o.getString("method"),
                        family);
        r.setVendorId(o.optString("vendorId", ""));
        r.setVendorName(o.optString("vendorName", ""));
        String siteKey = o.optString("siteKey", "");
        if (!siteKey.isEmpty()) {
            r.setSiteKey(siteKey);
        }
        String tokenField = o.optString("tokenField", "");
        if (!tokenField.isEmpty()) {
            r.setTokenField(tokenField);
        }
        String tokenHeader = o.optString("tokenHeader", "");
        if (!tokenHeader.isEmpty()) {
            r.setTokenHeader(tokenHeader);
        }
        String tokenCookie = o.optString("tokenCookie", "");
        if (!tokenCookie.isEmpty()) {
            r.setTokenCookie(tokenCookie);
        }
        r.setEvidence(o.optString("evidence", ""));
        r.setReportOnly(o.optBoolean("reportOnly", false));
        r.setSourceHistoryId(o.optInt("sourceHistoryId", 0));
        String sourcePageUrl = o.optString("sourcePageUrl", "");
        if (!sourcePageUrl.isEmpty()) {
            r.setSourcePageUrl(sourcePageUrl);
        }
        try {
            r.setBodyType(FormControlRecord.BodyType.valueOf(o.optString("bodyType", "FORM")));
        } catch (IllegalArgumentException ignored) {
            // Keep default.
        }
        r.setLastTested(o.optLong("lastTested", 0));
        r.setLastTestSummary(o.optString("lastTestSummary", ""));
        r.setPreviousLastTestSummary(o.optString("previousLastTestSummary", ""));
        r.setPreviousFindings(stringList(o.optJSONArray("previousFindings")));
        try {
            r.setTriageStatus(com.crimsonwall.crimsoncaptcha.catalog.TriageStatus.valueOf(
                    o.optString("triageStatus", "OPEN")));
        } catch (IllegalArgumentException ignored) {
            // Keep default OPEN.
        }
        r.setTriageNote(o.optString("triageNote", ""));
        String baselineSource = o.optString("baselineSource", "");
        if (!baselineSource.isEmpty()) {
            try {
                r.setBaselineSource(FormControlRecord.BaselineSource.valueOf(baselineSource));
            } catch (IllegalArgumentException ignored) {
                // Leave unknown provenance unset.
            }
        }
        r.setBaselineCapturedAt(o.optLong("baselineCapturedAt", 0));
        r.setBaselineHistoryId(o.optInt("baselineHistoryId", 0));
        JSONObject fields = o.optJSONObject("fields");
        LinkedHashMap<String, String> fieldMap = new LinkedHashMap<>();
        if (fields != null) {
            for (String name : fields.keySet()) {
                fieldMap.put(name, fields.optString(name, ""));
            }
        }
        if (!fieldMap.isEmpty()) {
            r.setFields(fieldMap);
        }
        r.setHoneypotFields(stringList(o.optJSONArray("honeypotFields")));
        r.setTimeTrapFields(stringList(o.optJSONArray("timeTrapFields")));
        Set<String> findings = new LinkedHashSet<>(stringList(o.optJSONArray("findings")));
        r.setFindings(findings);
        JSONObject f = o.optJSONObject("happyFingerprint");
        if (f != null) {
            ResponseFingerprint.RedirectClass redirect;
            try {
                redirect =
                        ResponseFingerprint.RedirectClass.valueOf(
                                f.optString("redirect", "NONE"));
            } catch (IllegalArgumentException e) {
                redirect = ResponseFingerprint.RedirectClass.NONE;
            }
            r.setHappyFingerprint(
                    new ResponseFingerprint(
                            f.optInt("statusClass", 0),
                            redirect,
                            f.optString("bodyHash", ""),
                            f.optBoolean("challengeMarkers", false),
                            f.optString("contentType", ""),
                                    f.optString("redirectTarget", ""))
                            .withSigns(stringList(f.optJSONArray("signs"))));
        }
        JSONArray hist = o.optJSONArray("baselineHistory");
        if (hist != null) {
            List<com.crimsonwall.crimsoncaptcha.catalog.BaselineSnapshot> restoredHistory =
                    new ArrayList<>();
            for (int i = 0; i < hist.length(); i++) {
                JSONObject so = hist.optJSONObject(i);
                if (so == null) {
                    continue;
                }
                FormControlRecord.BaselineSource source;
                try {
                    source =
                            FormControlRecord.BaselineSource.valueOf(
                                    so.optString("source", "AUTO"));
                } catch (IllegalArgumentException e) {
                    source = FormControlRecord.BaselineSource.AUTO;
                }
                ResponseFingerprint.RedirectClass redirect;
                try {
                    redirect =
                            ResponseFingerprint.RedirectClass.valueOf(
                                    so.optString("redirect", "NONE"));
                } catch (IllegalArgumentException e) {
                    redirect = ResponseFingerprint.RedirectClass.NONE;
                }
                ResponseFingerprint snapFp =
                        new ResponseFingerprint(
                                so.optInt("statusClass", 0),
                                redirect,
                                so.optString("bodyHash", ""),
                                so.optBoolean("challengeMarkers", false),
                                so.optString("contentType", ""));
                restoredHistory.add(
                        new com.crimsonwall.crimsoncaptcha.catalog.BaselineSnapshot(
                                source, so.optLong("capturedAt", 0), so.optInt("historyId", 0), snapFp));
            }
            r.restoreBaselineHistory(restoredHistory);
        }
        JSONObject t = o.optJSONObject("requestTemplate");
        if (t != null) {
            try {
                HttpRequestHeader header = new HttpRequestHeader(t.optString("header", ""));
                HttpMessage msg = new HttpMessage(header);
                msg.getRequestBody().setBody(t.optString("body", ""));
                r.setRequestTemplate(msg);
            } catch (Exception e) {
                LOGGER.debug("Could not restore request template for {}", r.getKey(), e);
            }
        }
        r.setNeedsCapture(o.optBoolean("needsCapture", false));
        return r;
    }

    private static List<String> stringList(JSONArray arr) {
        List<String> out = new ArrayList<>();
        if (arr != null) {
            for (int i = 0; i < arr.length(); i++) {
                String v = arr.optString(i, null);
                if (v != null) {
                    out.add(v);
                }
            }
        }
        return out;
    }

    // --- tokens --------------------------------------------------------------

    private static JSONObject tokenToJson(CapturedToken t) {
        JSONObject o = new JSONObject();
        o.put("formKey", t.getFormKey());
        o.put("value", t.getValue());
        o.put("timestamp", t.getTimestamp());
        o.put("historyId", t.getHistoryId());
        JSONObject fields = new JSONObject();
        for (Map.Entry<String, String> e : t.getFieldValues().entrySet()) {
            fields.put(e.getKey(), e.getValue());
        }
        o.put("fields", fields);
        return o;
    }

    private static CapturedToken tokenFromJson(JSONObject o) {
        JSONObject fields = o.optJSONObject("fields");
        LinkedHashMap<String, String> fieldMap = new LinkedHashMap<>();
        if (fields != null) {
            for (String name : fields.keySet()) {
                fieldMap.put(name, fields.optString(name, ""));
            }
        }
        return new CapturedToken(
                o.getString("value"),
                o.getString("formKey"),
                o.optLong("timestamp", System.currentTimeMillis()),
                o.optInt("historyId", 0),
                fieldMap);
    }

    // --- results -------------------------------------------------------------

    private static JSONObject resultToJson(TestRunResult r) {
        JSONObject o = new JSONObject();
        o.put("requestsSent", r.getRequestsSent());
        o.put("volumeCapped", r.isVolumeCapped());
        JSONArray arr = new JSONArray();
        for (TestOutcome outcome : r.getOutcomes()) {
            JSONObject oo = new JSONObject();
            oo.put("test", outcome.getTestType().name());
            oo.put("label", outcome.getLabel());
            oo.put("requestSummary", outcome.getRequestSummary());
            oo.put("responseSummary", outcome.getResponseSummary());
            if (outcome.getVerdict() != null) {
                oo.put("verdict", outcome.getVerdict().name());
            }
            if (outcome.getFinding() != null) {
                oo.put("finding", outcome.getFinding().name());
            }
            oo.put("note", outcome.getNote());
            oo.put("skipped", outcome.isSkipped());
            oo.put("skipReason", outcome.getSkipReason());
            oo.put("requestBodySnippet", outcome.getRequestBodySnippet());
            oo.put("responseBodySnippet", outcome.getResponseBodySnippet());
            oo.put("requestHeaders", outcome.getRequestHeaders());
            oo.put("responseHeaders", outcome.getResponseHeaders());
            arr.put(oo);
        }
        o.put("outcomes", arr);
        return o;
    }

    private static TestRunResult resultFromJson(String formKey, JSONObject o) {
        List<TestOutcome> outcomes = new ArrayList<>();
        JSONArray arr = o.optJSONArray("outcomes");
        if (arr != null) {
            for (int i = 0; i < arr.length(); i++) {
                JSONObject oo = arr.optJSONObject(i);
                if (oo == null) {
                    continue;
                }
                TestType type = TestType.valueOf(oo.getString("test"));
                Verdict verdict = null;
                String v = oo.optString("verdict", "");
                if (!v.isEmpty()) {
                    try {
                        verdict = Verdict.valueOf(v);
                    } catch (IllegalArgumentException ignored) {
                        // Leave null.
                    }
                }
                FindingType finding = null;
                String f = oo.optString("finding", "");
                if (!f.isEmpty()) {
                    try {
                        finding = FindingType.valueOf(f);
                    } catch (IllegalArgumentException ignored) {
                        // Leave null.
                    }
                }
                outcomes.add(
                        TestOutcome.restore(
                                type,
                                oo.optString("label", ""),
                                oo.optString("requestSummary", ""),
                                oo.optString("responseSummary", ""),
                                verdict,
                                finding,
                                oo.optString("note", ""),
                                oo.optBoolean("skipped", false),
                                oo.optString("skipReason", ""),
                                oo.optString("requestBodySnippet", ""),
                                oo.optString("responseBodySnippet", ""),
                                oo.optString("requestHeaders", ""),
                                oo.optString("responseHeaders", "")));
            }
        }
        return TestRunResult.restore(
                formKey,
                outcomes,
                o.optInt("requestsSent", 0),
                o.optBoolean("volumeCapped", false));
    }
}
