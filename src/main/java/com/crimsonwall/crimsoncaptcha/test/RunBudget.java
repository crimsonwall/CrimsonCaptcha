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

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * Shared request budget and per-host cooldown breaker for one test run. Acquired before every
 * request so the per-run and per-host caps hold across records, not only per action.
 */
public final class RunBudget {

    private final int maxPerRun;
    private final int maxPerHost;
    private final long cooldownMillis;
    private final LongSupplier clockNanos;
    private final Map<String, Integer> perHost = new HashMap<>();
    private final Map<String, Long> cooldownUntil = new HashMap<>();
    private int total;

    public RunBudget(int maxPerRun, int maxPerHost, long cooldownMillis) {
        this(maxPerRun, maxPerHost, cooldownMillis, System::nanoTime);
    }

    public RunBudget(
            int maxPerRun, int maxPerHost, long cooldownMillis, LongSupplier clockNanos) {
        this.maxPerRun = Math.max(0, maxPerRun);
        this.maxPerHost = Math.max(0, maxPerHost);
        this.cooldownMillis = Math.max(0L, cooldownMillis);
        this.clockNanos = clockNanos;
    }

    /**
     * Attempts to reserve one request for the host.
     *
     * @return {@code true} when the request may be sent
     */
    public synchronized boolean tryAcquire(String host) {
        String h = host == null ? "" : host.toLowerCase(Locale.ROOT);
        long now = clockNanos.getAsLong();
        Long until = cooldownUntil.get(h);
        if (until != null && now < until) {
            return false;
        }
        if (maxPerRun > 0 && total >= maxPerRun) {
            return false;
        }
        int hostCount = perHost.getOrDefault(h, 0);
        if (maxPerHost > 0 && hostCount >= maxPerHost) {
            return false;
        }
        total++;
        perHost.put(h, hostCount + 1);
        return true;
    }

    /** Starts a cooldown for the host (e.g. after a 429/503/challenge response). */
    public synchronized void onRateLimited(String host) {
        if (cooldownMillis <= 0) {
            return;
        }
        String h = host == null ? "" : host.toLowerCase(Locale.ROOT);
        cooldownUntil.put(h, clockNanos.getAsLong() + cooldownMillis * 1_000_000L);
    }

    public synchronized boolean isCoolingDown(String host) {
        String h = host == null ? "" : host.toLowerCase(Locale.ROOT);
        Long until = cooldownUntil.get(h);
        return until != null && clockNanos.getAsLong() < until;
    }

    public synchronized int totalRequests() {
        return total;
    }

    public synchronized int requestsForHost(String host) {
        return perHost.getOrDefault(host == null ? "" : host.toLowerCase(Locale.ROOT), 0);
    }

    public synchronized boolean runCapReached() {
        return maxPerRun > 0 && total >= maxPerRun;
    }
}
