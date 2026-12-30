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
package com.crimsonwall.crimsoncaptcha.token;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Stores genuine tokens observed in proxied submissions, per guarded form. Bounded per form so
 * long sessions cannot grow the store without limit.
 */
public final class TokenStore {

    private final Map<String, Deque<CapturedToken>> byForm = new ConcurrentHashMap<>();
    private final Map<String, Deque<CapturedToken>> previousByForm = new ConcurrentHashMap<>();
    private final int maxPerForm;

    public TokenStore(int maxPerForm) {
        this.maxPerForm = Math.max(1, maxPerForm);
    }

    /** Records a single-value token seen in a submission of {@code formKey}. */
    public void capture(String formKey, String value, int historyId) {
        capture(formKey, value, Map.of(), historyId);
    }

    /** Records a token (and any sibling fields of a multi-field token) from one submission. */
    public void capture(
            String formKey, String value, Map<String, String> fieldValues, int historyId) {
        if (formKey == null || value == null || value.isEmpty()) {
            return;
        }
        Deque<CapturedToken> deque =
                byForm.computeIfAbsent(formKey, k -> new ArrayDeque<>());
        synchronized (deque) {
            // Replace an identical re-submitted value rather than duplicating it.
            deque.removeIf(t -> t.getValue().equals(value));
            deque.addLast(
                    new CapturedToken(
                            value,
                            formKey,
                            System.currentTimeMillis(),
                            historyId,
                            fieldValues));
            while (deque.size() > maxPerForm) {
                deque.removeFirst();
            }
        }
    }

    /** Most recent token for a form (already sent by the browser, i.e. used). */
    public CapturedToken latest(String formKey) {
        Deque<CapturedToken> deque = byForm.get(formKey);
        if (deque == null) {
            return null;
        }
        synchronized (deque) {
            return deque.peekLast();
        }
    }

    /** Any token for a form older than {@code minAgeMs}, preferring the oldest. */
    public CapturedToken olderThan(String formKey, long minAgeMs) {
        Deque<CapturedToken> deque = byForm.get(formKey);
        if (deque == null) {
            return null;
        }
        synchronized (deque) {
            CapturedToken best = null;
            for (CapturedToken t : deque) {
                if (t.ageMs() >= minAgeMs && (best == null || t.getTimestamp() < best.getTimestamp())) {
                    best = t;
                }
            }
            return best;
        }
    }

    /** Most recent token captured for a different form (cross-context test). */
    public CapturedToken latestFromOtherForm(String formKey) {
        return latestFromOtherForm(formKey, null);
    }

    /**
     * Most recent token from another form, preferring a form on the same host when possible so
     * cross-context probes stay realistic (same site, different action) before falling back to a
     * different host.
     */
    public CapturedToken latestFromOtherForm(String formKey, String preferredHost) {
        CapturedToken bestSameHost = null;
        CapturedToken bestAny = null;
        String wanted = preferredHost == null ? "" : preferredHost.toLowerCase(Locale.ROOT);
        for (Map.Entry<String, Deque<CapturedToken>> e : byForm.entrySet()) {
            if (e.getKey().equals(formKey)) {
                continue;
            }
            CapturedToken t;
            synchronized (e.getValue()) {
                t = e.getValue().peekLast();
            }
            if (t == null) {
                continue;
            }
            if (bestAny == null || t.getTimestamp() > bestAny.getTimestamp()) {
                bestAny = t;
            }
            if (!wanted.isEmpty() && wanted.equals(hostOfKey(e.getKey()))) {
                if (bestSameHost == null || t.getTimestamp() > bestSameHost.getTimestamp()) {
                    bestSameHost = t;
                }
            }
        }
        // A known target host gets only tokens of that host.
        return wanted.isEmpty() ? bestAny : bestSameHost;
    }

    private static String hostOfKey(String key) {
        if (key == null) {
            return "";
        }
        int bar = key.indexOf('|');
        String url = bar >= 0 ? key.substring(bar + 1) : key;
        try {
            java.net.URI uri = java.net.URI.create(url);
            String host = uri.getHost();
            return host == null ? "" : host.toLowerCase(Locale.ROOT);
        } catch (RuntimeException e) {
            return "";
        }
    }

    public int countFor(String formKey) {
        Deque<CapturedToken> deque = byForm.get(formKey);
        if (deque == null) {
            return 0;
        }
        synchronized (deque) {
            return deque.size();
        }
    }

    public List<String> formKeys() {
        return new ArrayList<>(byForm.keySet());
    }

    /**
     * Moves the current session's captured tokens into the previous-session pool (used when the
     * ZAP session changes) so cross-session token probes can replay them.
     */
    public void archiveCurrentSession() {
        for (Map.Entry<String, Deque<CapturedToken>> e : byForm.entrySet()) {
            Deque<CapturedToken> copy;
            synchronized (e.getValue()) {
                copy = new ArrayDeque<>(e.getValue());
            }
            if (!copy.isEmpty()) {
                previousByForm.put(e.getKey(), copy);
            }
        }
        byForm.clear();
    }

    /** Most recent token captured for this form in a previous ZAP session, if any. */
    public CapturedToken latestFromPreviousSession(String formKey) {
        Deque<CapturedToken> deque = previousByForm.get(formKey);
        if (deque == null) {
            return null;
        }
        synchronized (deque) {
            return deque.peekLast();
        }
    }

    /** Snapshot of all captured tokens per form (oldest first), for session persistence. */
    public Map<String, List<CapturedToken>> snapshot() {
        Map<String, List<CapturedToken>> out = new LinkedHashMap<>();
        for (Map.Entry<String, Deque<CapturedToken>> e : byForm.entrySet()) {
            synchronized (e.getValue()) {
                out.put(e.getKey(), new ArrayList<>(e.getValue()));
            }
        }
        return out;
    }

    /** Restores a captured token during session persistence load (bounded per form). */
    public void restore(CapturedToken token) {
        if (token == null || token.getFormKey() == null || token.getValue() == null) {
            return;
        }
        Deque<CapturedToken> deque =
                byForm.computeIfAbsent(token.getFormKey(), k -> new ArrayDeque<>());
        synchronized (deque) {
            deque.removeIf(t -> t.getValue().equals(token.getValue()));
            deque.addLast(token);
            while (deque.size() > maxPerForm) {
                deque.removeFirst();
            }
        }
    }

    public void clear() {
        byForm.clear();
        previousByForm.clear();
    }
}
