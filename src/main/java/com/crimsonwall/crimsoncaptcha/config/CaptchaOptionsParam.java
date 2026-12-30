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
package com.crimsonwall.crimsoncaptcha.config;

import java.util.ArrayList;
import java.util.List;
import org.apache.commons.configuration.FileConfiguration;
import org.parosproxy.paros.common.AbstractParam;

/**
 * ZAP-native options parameter bridging the global ZAP config ({@code -config
 * crimsoncaptcha.*=...}, API option view/action, options export) to {@link CaptchaConfig}.
 */
public final class CaptchaOptionsParam extends AbstractParam {

    private static final String PREFIX = "crimsoncaptcha.";
    private static final String K_PASSIVE = PREFIX + "passive.enabled";
    private static final String K_SCOPE_ONLY = PREFIX + "catalog.scopeOnly";
    private static final String K_TEST_ABSENT = PREFIX + "test.tokenAbsent";
    private static final String K_TEST_EMPTY = PREFIX + "test.tokenEmpty";
    private static final String K_TEST_GARBAGE = PREFIX + "test.tokenGarbage";
    private static final String K_TEST_REPLAY = PREFIX + "test.tokenReplay";
    private static final String K_TEST_CROSS = PREFIX + "test.tokenCrossContext";
    private static final String K_TEST_STALE = PREFIX + "test.tokenStale";
    private static final String K_TEST_BRANCH = PREFIX + "test.branch";
    private static final String K_TEST_HONEYPOT = PREFIX + "test.honeypot";
    private static final String K_TEST_VERB = PREFIX + "test.verbAlternate";
    private static final String K_TEST_FAMILY = PREFIX + "test.tokenFamilyCorrupt";
    private static final String K_TEST_CROSS_SESSION = PREFIX + "test.tokenCrossSession";
    private static final String K_TEST_DOUBLE_USE = PREFIX + "test.tokenDoubleUse";
    private static final String K_MAX_REQUESTS = PREFIX + "safety.maxRequestsPerAction";
    private static final String K_MAX_RUN = PREFIX + "safety.maxRequestsPerRun";
    private static final String K_MAX_HOST = PREFIX + "safety.maxRequestsPerHost";
    private static final String K_COOLDOWN = PREFIX + "safety.hostCooldownMillis";
    private static final String K_STOP_ON_RATE_LIMIT = PREFIX + "safety.stopOnRateLimit";
    private static final String K_REQUIRE_SCOPE = PREFIX + "safety.requireScopeForRuns";
    private static final String K_PACE = PREFIX + "safety.paceMillis";
    private static final String K_STALE_SECONDS = PREFIX + "token.staleThresholdSeconds";
    private static final String K_MAX_TOKENS = PREFIX + "token.maxPerForm";
    private static final String K_IDENTITY_REGEX = PREFIX + "branch.identityFieldRegex";
    private static final String K_STRIP_REGEXES = PREFIX + "normalise.stripRegexes";
    private static final String K_DETECTIONS_PATH = PREFIX + "catalog.userDetectionsPath";

    private final CaptchaConfig config;

    public CaptchaOptionsParam(CaptchaConfig config) {
        this.config = config;
    }

    @Override
    protected void parse() {
        FileConfiguration c = getConfig();
        if (c == null) {
            return;
        }
        if (c.containsKey(K_PASSIVE)) {
            config.setPassiveEnabled(c.getBoolean(K_PASSIVE, config.isPassiveEnabled()));
        }
        if (c.containsKey(K_SCOPE_ONLY)) {
            config.setScopeOnlyCatalog(c.getBoolean(K_SCOPE_ONLY, config.isScopeOnlyCatalog()));
        }
        if (c.containsKey(K_TEST_ABSENT)) {
            config.setTestAbsent(c.getBoolean(K_TEST_ABSENT, config.isTestAbsent()));
        }
        if (c.containsKey(K_TEST_EMPTY)) {
            config.setTestEmpty(c.getBoolean(K_TEST_EMPTY, config.isTestEmpty()));
        }
        if (c.containsKey(K_TEST_GARBAGE)) {
            config.setTestGarbage(c.getBoolean(K_TEST_GARBAGE, config.isTestGarbage()));
        }
        if (c.containsKey(K_TEST_REPLAY)) {
            config.setTestReplay(c.getBoolean(K_TEST_REPLAY, config.isTestReplay()));
        }
        if (c.containsKey(K_TEST_CROSS)) {
            config.setTestCrossContext(c.getBoolean(K_TEST_CROSS, config.isTestCrossContext()));
        }
        if (c.containsKey(K_TEST_STALE)) {
            config.setTestStale(c.getBoolean(K_TEST_STALE, config.isTestStale()));
        }
        if (c.containsKey(K_TEST_BRANCH)) {
            config.setTestBranch(c.getBoolean(K_TEST_BRANCH, config.isTestBranch()));
        }
        if (c.containsKey(K_TEST_HONEYPOT)) {
            config.setTestHoneypot(c.getBoolean(K_TEST_HONEYPOT, config.isTestHoneypot()));
        }
        if (c.containsKey(K_TEST_VERB)) {
            config.setTestVerb(c.getBoolean(K_TEST_VERB, config.isTestVerb()));
        }
        if (c.containsKey(K_TEST_FAMILY)) {
            config.setTestFamilyCorrupt(
                    c.getBoolean(K_TEST_FAMILY, config.isTestFamilyCorrupt()));
        }
        if (c.containsKey(K_TEST_CROSS_SESSION)) {
            config.setTestCrossSession(
                    c.getBoolean(K_TEST_CROSS_SESSION, config.isTestCrossSession()));
        }
        if (c.containsKey(K_TEST_DOUBLE_USE)) {
            config.setTestDoubleUse(c.getBoolean(K_TEST_DOUBLE_USE, config.isTestDoubleUse()));
        }
        if (c.containsKey(K_MAX_REQUESTS)) {
            config.setMaxRequestsPerAction(
                    c.getInt(K_MAX_REQUESTS, config.getMaxRequestsPerAction()));
        }
        if (c.containsKey(K_MAX_RUN)) {
            config.setMaxRequestsPerRun(c.getInt(K_MAX_RUN, config.getMaxRequestsPerRun()));
        }
        if (c.containsKey(K_MAX_HOST)) {
            config.setMaxRequestsPerHost(c.getInt(K_MAX_HOST, config.getMaxRequestsPerHost()));
        }
        if (c.containsKey(K_COOLDOWN)) {
            config.setHostCooldownMillis(c.getInt(K_COOLDOWN, config.getHostCooldownMillis()));
        }
        if (c.containsKey(K_STOP_ON_RATE_LIMIT)) {
            config.setStopOnRateLimit(
                    c.getBoolean(K_STOP_ON_RATE_LIMIT, config.isStopOnRateLimit()));
        }
        if (c.containsKey(K_REQUIRE_SCOPE)) {
            config.setRequireScopeForRuns(
                    c.getBoolean(K_REQUIRE_SCOPE, config.isRequireScopeForRuns()));
        }
        if (c.containsKey(K_PACE)) {
            config.setPaceMillis(c.getInt(K_PACE, config.getPaceMillis()));
        }
        if (c.containsKey(K_STALE_SECONDS)) {
            config.setStaleThresholdSeconds(
                    c.getInt(K_STALE_SECONDS, config.getStaleThresholdSeconds()));
        }
        if (c.containsKey(K_MAX_TOKENS)) {
            config.setMaxTokensPerForm(c.getInt(K_MAX_TOKENS, config.getMaxTokensPerForm()));
        }
        if (c.containsKey(K_IDENTITY_REGEX)) {
            config.setIdentityFieldRegex(
                    c.getString(K_IDENTITY_REGEX, config.getIdentityFieldRegex()));
        }
        if (c.containsKey(K_STRIP_REGEXES)) {
            List<String> strips = new ArrayList<>();
            for (Object v : c.getList(K_STRIP_REGEXES)) {
                if (v != null) {
                    strips.add(String.valueOf(v));
                }
            }
            config.setStripRegexes(strips);
        }
        if (c.containsKey(K_DETECTIONS_PATH)) {
            config.setUserDetectionsPath(
                    c.getString(K_DETECTIONS_PATH, config.getUserDetectionsPath()));
        }
    }

    /** Copies the current CaptchaConfig values into the ZAP global config for options export/API. */
    public void syncFromConfig() {
        FileConfiguration c = getConfig();
        if (c == null) {
            return;
        }
        c.setProperty(K_PASSIVE, config.isPassiveEnabled());
        c.setProperty(K_SCOPE_ONLY, config.isScopeOnlyCatalog());
        c.setProperty(K_TEST_ABSENT, config.isTestAbsent());
        c.setProperty(K_TEST_EMPTY, config.isTestEmpty());
        c.setProperty(K_TEST_GARBAGE, config.isTestGarbage());
        c.setProperty(K_TEST_REPLAY, config.isTestReplay());
        c.setProperty(K_TEST_CROSS, config.isTestCrossContext());
        c.setProperty(K_TEST_STALE, config.isTestStale());
        c.setProperty(K_TEST_BRANCH, config.isTestBranch());
        c.setProperty(K_TEST_HONEYPOT, config.isTestHoneypot());
        c.setProperty(K_TEST_VERB, config.isTestVerb());
        c.setProperty(K_TEST_FAMILY, config.isTestFamilyCorrupt());
        c.setProperty(K_TEST_CROSS_SESSION, config.isTestCrossSession());
        c.setProperty(K_TEST_DOUBLE_USE, config.isTestDoubleUse());
        c.setProperty(K_MAX_REQUESTS, config.getMaxRequestsPerAction());
        c.setProperty(K_MAX_RUN, config.getMaxRequestsPerRun());
        c.setProperty(K_MAX_HOST, config.getMaxRequestsPerHost());
        c.setProperty(K_COOLDOWN, config.getHostCooldownMillis());
        c.setProperty(K_STOP_ON_RATE_LIMIT, config.isStopOnRateLimit());
        c.setProperty(K_REQUIRE_SCOPE, config.isRequireScopeForRuns());
        c.setProperty(K_PACE, config.getPaceMillis());
        c.setProperty(K_STALE_SECONDS, config.getStaleThresholdSeconds());
        c.setProperty(K_MAX_TOKENS, config.getMaxTokensPerForm());
        c.setProperty(K_IDENTITY_REGEX, config.getIdentityFieldRegex());
        c.setProperty(K_STRIP_REGEXES, config.getStripRegexes());
        c.setProperty(K_DETECTIONS_PATH, config.getUserDetectionsPath());
    }
}
