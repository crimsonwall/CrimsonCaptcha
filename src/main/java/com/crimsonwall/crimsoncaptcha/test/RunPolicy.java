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

import com.crimsonwall.crimsoncaptcha.config.CaptchaConfig;
import java.util.Locale;
import java.util.Set;

/** Run-level safety policy shared by the panel, API and automation callers. */
public final class RunPolicy {

    private final int maxRequestsPerRun;
    private final int maxRequestsPerHost;
    private final long cooldownMillis;
    private final boolean requireScope;
    private final boolean dryRun;
    private final Set<String> deniedHosts;
    private final Set<String> allowedHosts;

    public RunPolicy(
            int maxRequestsPerRun,
            int maxRequestsPerHost,
            long cooldownMillis,
            boolean requireScope,
            boolean dryRun,
            Set<String> deniedHosts,
            Set<String> allowedHosts) {
        this.maxRequestsPerRun = Math.max(0, maxRequestsPerRun);
        this.maxRequestsPerHost = Math.max(0, maxRequestsPerHost);
        this.cooldownMillis = Math.max(0L, cooldownMillis);
        this.requireScope = requireScope;
        this.dryRun = dryRun;
        this.deniedHosts = deniedHosts == null ? Set.of() : Set.copyOf(lower(deniedHosts));
        this.allowedHosts = allowedHosts == null ? Set.of() : Set.copyOf(lower(allowedHosts));
    }

    public static RunPolicy fromConfig(CaptchaConfig config) {
        return new RunPolicy(
                config.getMaxRequestsPerRun(),
                config.getMaxRequestsPerHost(),
                config.getHostCooldownMillis(),
                config.isRequireScopeForRuns(),
                false,
                Set.of(),
                Set.of());
    }

    /** Copy with scope enforcement enabled (recommended for API/AF/CI runs). */
    public RunPolicy withRequireScope(boolean require) {
        return new RunPolicy(
                maxRequestsPerRun,
                maxRequestsPerHost,
                cooldownMillis,
                require,
                dryRun,
                deniedHosts,
                allowedHosts);
    }

    /** Copy that requires scope when this policy or the caller requires it. */
    public RunPolicy orRequireScope(boolean require) {
        return withRequireScope(requireScope || require);
    }

    public RunPolicy withDryRun(boolean dryRun) {
        return new RunPolicy(
                maxRequestsPerRun,
                maxRequestsPerHost,
                cooldownMillis,
                requireScope,
                dryRun,
                deniedHosts,
                allowedHosts);
    }

    public RunPolicy withHosts(Set<String> allowedHosts, Set<String> deniedHosts) {
        return new RunPolicy(
                maxRequestsPerRun,
                maxRequestsPerHost,
                cooldownMillis,
                requireScope,
                dryRun,
                deniedHosts,
                allowedHosts);
    }

    private static Set<String> lower(Set<String> hosts) {
        java.util.Set<String> out = new java.util.HashSet<>();
        for (String h : hosts) {
            if (h != null && !h.isBlank()) {
                out.add(h.trim().toLowerCase(Locale.ROOT));
            }
        }
        return out;
    }

    /** Returns null when the policy permits probing the host, or a human-readable reason. */
    public String hostBlockReason(String host) {
        if (host == null || host.isBlank()) {
            return null;
        }
        String h = host.toLowerCase(Locale.ROOT);
        if (deniedHosts.contains(h)) {
            return "host " + host + " is denied by the run policy";
        }
        if (!allowedHosts.isEmpty() && !allowedHosts.contains(h)) {
            return "host " + host + " is not in the run-policy allow list";
        }
        return null;
    }

    public RunBudget newBudget() {
        return new RunBudget(maxRequestsPerRun, maxRequestsPerHost, cooldownMillis);
    }

    public int getMaxRequestsPerRun() {
        return maxRequestsPerRun;
    }

    public int getMaxRequestsPerHost() {
        return maxRequestsPerHost;
    }

    public long getCooldownMillis() {
        return cooldownMillis;
    }

    public boolean isRequireScope() {
        return requireScope;
    }

    public boolean isDryRun() {
        return dryRun;
    }

    public Set<String> getDeniedHosts() {
        return deniedHosts;
    }

    public Set<String> getAllowedHosts() {
        return allowedHosts;
    }
}
