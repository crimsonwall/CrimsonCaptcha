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

import java.net.URI;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Per-session, in-memory catalog of catalogued forms and the controls guarding them. Updated by
 * the passive scanner (form pages) and the request listener (genuine submissions); cleared when
 * the session changes.
 */
public final class ControlStore {

    /** Notified whenever a record is added or materially updated. */
    public interface Listener {
        void catalogChanged();
    }

    /** A hostile or very large site must not grow the catalogue without limit. */
    static final int MAX_RECORDS = 5000;

    private final Map<String, FormControlRecord> records = new ConcurrentHashMap<>();
    private final List<Listener> listeners = new CopyOnWriteArrayList<>();

    /** Builds the store key for an action: {@code METHOD|scheme://host/path} (query/fragment dropped). */
    public static String keyFor(String method, String urlWithoutQuery) {
        String m = method == null ? "" : method.toUpperCase(Locale.ROOT);
        return m + "|" + normaliseUrl(urlWithoutQuery);
    }

    /**
     * Normalises a URL for store keys: query and fragment dropped, scheme/host lower-cased, an
     * empty path represented as {@code /}. Falls back to string-level stripping if the URL is not
     * a valid absolute URI.
     */
    public static String normaliseUrl(String url) {
        if (url == null || url.isEmpty()) {
            return "";
        }
        try {
            URI u = new URI(url);
            if (u.getScheme() != null && u.getHost() != null) {
                String path = u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
                URI normalised =
                        new URI(
                                u.getScheme().toLowerCase(Locale.ROOT),
                                u.getUserInfo(),
                                u.getHost().toLowerCase(Locale.ROOT),
                                u.getPort(),
                                path,
                                null,
                                null);
                return normalised.toString();
            }
        } catch (Exception ignored) {
            // Fall through to string-level stripping.
        }
        String out = url;
        int cut = out.indexOf('?');
        if (cut >= 0) {
            out = out.substring(0, cut);
        }
        cut = out.indexOf('#');
        if (cut >= 0) {
            out = out.substring(0, cut);
        }
        return out;
    }

    /** Extracts the host from a URL (handles IPv6 and userinfo), or {@code null}. */
    public static String hostOf(String url) {
        if (url == null || url.isEmpty()) {
            return null;
        }
        try {
            URI u = new URI(url);
            String host = u.getHost();
            if (host != null && !host.isEmpty()) {
                if (host.startsWith("[") && host.endsWith("]")) {
                    return host.substring(1, host.length() - 1);
                }
                return host;
            }
        } catch (Exception ignored) {
            // Fall through.
        }
        return null;
    }

    /** Normalises a message URI for store lookup (query string and fragment dropped). */
    public static String urlKeyOf(HttpMessage msg) {
        if (msg == null || msg.getRequestHeader() == null) {
            return "";
        }
        return normaliseUrl(msg.getRequestHeader().getURI().toString());
    }

    public void addListener(Listener listener) {
        listeners.add(listener);
    }

    public void removeListener(Listener listener) {
        listeners.remove(listener);
    }

    private void fireChanged() {
        for (Listener l : listeners) {
            try {
                l.catalogChanged();
            } catch (RuntimeException ignored) {
                // Listener errors must not break scanning.
            }
        }
    }

    /**
     * Inserts or updates a record. Detection fields (vendor, family, token field) only overwrite
     * when non-null so a later partial update cannot erase known state.
     *
     * @return the stored record
     */
    public FormControlRecord upsert(FormControlRecord candidate) {
        if (records.size() >= MAX_RECORDS && !records.containsKey(candidate.getKey())) {
            return candidate;
        }
        FormControlRecord stored =
                records.compute(
                        candidate.getKey(),
                        (k, existing) -> {
                            if (existing == null) {
                                return candidate;
                            }
                            if (candidate.isReportOnly() && !existing.isReportOnly()) {
                                // A page-level script must not change a real form record.
                                return existing;
                            }
                            if (!candidate.isReportOnly() && existing.isReportOnly()) {
                                // The real form record replaces the page-level one.
                                existing.setReportOnly(false);
                            }
                            mergeInto(existing, candidate);
                            return existing;
                        });
        fireChanged();
        return stored;
    }

    private static void mergeInto(FormControlRecord target, FormControlRecord source) {
        if (source.getVendorName() != null && !source.getVendorName().isEmpty()) {
            target.setVendorId(source.getVendorId());
            target.setVendorName(source.getVendorName());
        }
        if (source.getFamily() != null) {
            target.setFamily(source.getFamily());
        }
        if (source.getSiteKey() != null) {
            target.setSiteKey(source.getSiteKey());
        }
        if (source.getTokenField() != null) {
            target.setTokenField(source.getTokenField());
        }
        if (source.getTokenHeader() != null) {
            target.setTokenHeader(source.getTokenHeader());
        }
        if (source.getTokenCookie() != null) {
            target.setTokenCookie(source.getTokenCookie());
        }
        if (source.getEvidence() != null && !source.getEvidence().isEmpty()) {
            target.setEvidence(source.getEvidence());
        }
        if (source.getSourceHistoryId() > 0) {
            target.setSourceHistoryId(source.getSourceHistoryId());
        }
        if (source.isReportOnly()) {
            target.setReportOnly(true);
        }
        // Passive form records carry mostly empty default values; never let them overwrite
        // values captured from a genuine submission.
        if (!source.getFields().isEmpty()
                && (target.getFields().isEmpty() || hasCapturedValues(source))) {
            target.setFields(source.getFields());
        }
        if (!source.getHoneypotFields().isEmpty()) {
            target.setHoneypotFields(source.getHoneypotFields());
        }
        if (!source.getTimeTrapFields().isEmpty()) {
            target.setTimeTrapFields(source.getTimeTrapFields());
        }
        if (source.getBodyType() != null
                && (source.getRequestTemplate() != null || target.getRequestTemplate() == null)) {
            target.setBodyType(source.getBodyType());
        }
        if (source.getRequestTemplate() != null) {
            target.setRequestTemplate(source.getRequestTemplate());
        }
        if (source.getHappyFingerprint() != null) {
            target.setHappyFingerprint(source.getHappyFingerprint());
        }
        // Keep a form page on the action host. Another host cannot replace it.
        boolean keepPage =
                target.getSourcePageUrl() != null
                        && Objects.equals(hostOf(target.getSourcePageUrl()), target.getHost())
                        && !Objects.equals(hostOf(source.getSourcePageUrl()), target.getHost());
        if (!keepPage
                && source.getSourcePageUrl() != null
                && !source.getSourcePageUrl().isEmpty()) {
            target.setSourcePageUrl(source.getSourcePageUrl());
        }
        target.touch();
    }

    private static boolean hasCapturedValues(FormControlRecord record) {
        for (String value : record.getFields().values()) {
            if (value != null && !value.isEmpty()) {
                return true;
            }
        }
        return false;
    }

    /** Finds the record matching a message's method and URI (query-insensitive). */
    public FormControlRecord findByMessage(HttpMessage msg) {
        if (msg == null || msg.getRequestHeader() == null) {
            return null;
        }
        return records.get(
                keyFor(
                        msg.getRequestHeader().getMethod(),
                        urlKeyOf(msg)));
    }

    public FormControlRecord get(String key) {
        return records.get(key);
    }

    /** Stable snapshot ordered by host, action and method so table rows never jump around. */
    public List<FormControlRecord> all() {
        List<FormControlRecord> out = new ArrayList<>(records.values());
        out.sort(
                Comparator.comparing(FormControlRecord::getHost, String.CASE_INSENSITIVE_ORDER)
                        .thenComparing(FormControlRecord::getActionUrl, String.CASE_INSENSITIVE_ORDER)
                        .thenComparing(FormControlRecord::getMethod, String.CASE_INSENSITIVE_ORDER));
        return out;
    }

    public List<FormControlRecord> byHost(String host) {
        List<FormControlRecord> out = new ArrayList<>();
        for (FormControlRecord r : records.values()) {
            if (host != null && host.equalsIgnoreCase(r.getHost())) {
                out.add(r);
            }
        }
        return out;
    }

    public int size() {
        return records.size();
    }

    public void clear() {
        records.clear();
        fireChanged();
    }

    /** Fires change notifications without modifying records (e.g. after a test run). */
    public void refresh() {
        fireChanged();
    }
}
