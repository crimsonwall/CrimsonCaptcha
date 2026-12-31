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

import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import org.apache.commons.configuration.ConfigurationException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/**
 * CrimsonCaptcha configuration, persisted to {@code ~/.zap/crimsoncaptcha/config.xml}.
 *
 * <p>Includes the safety rails required by the concept: a per-action request cap and per-variant
 * enables, so enforcement verification stays volume-capped by construction.
 */
public class CaptchaConfig {

    private static final Logger LOGGER = LogManager.getLogger(CaptchaConfig.class);

    private static final String CONFIG_DIR = "crimsoncaptcha";
    private static final String CONFIG_FILE = "config.xml";

    private static final String KEY_PASSIVE_ENABLED = "passive.enabled";
    private static final String KEY_TEST_ABSENT = "test.tokenAbsent";
    private static final String KEY_TEST_EMPTY = "test.tokenEmpty";
    private static final String KEY_TEST_GARBAGE = "test.tokenGarbage";
    private static final String KEY_TEST_REPLAY = "test.tokenReplay";
    private static final String KEY_TEST_CROSS = "test.tokenCrossContext";
    private static final String KEY_TEST_STALE = "test.tokenStale";
    private static final String KEY_TEST_BRANCH = "test.branch";
    private static final String KEY_TEST_HONEYPOT = "test.honeypot";
    private static final String KEY_TEST_VERB = "test.verbAlternate";
    private static final String KEY_TEST_FAMILY = "test.tokenFamilyCorrupt";
    private static final String KEY_TEST_CROSS_SESSION = "test.tokenCrossSession";
    private static final String KEY_TEST_DOUBLE_USE = "test.tokenDoubleUse";
    private static final String KEY_MAX_REQUESTS = "safety.maxRequestsPerAction";
    private static final String KEY_PACE_MILLIS = "safety.paceMillis";
    private static final String KEY_STOP_ON_RATE_LIMIT = "safety.stopOnRateLimit";
    private static final String KEY_MAX_REQUESTS_PER_RUN = "safety.maxRequestsPerRun";
    private static final String KEY_MAX_REQUESTS_PER_HOST = "safety.maxRequestsPerHost";
    private static final String KEY_HOST_COOLDOWN_MILLIS = "safety.hostCooldownMillis";
    private static final String KEY_REQUIRE_SCOPE_RUNS = "safety.requireScopeForRuns";
    private static final String KEY_SCOPE_ONLY = "catalog.scopeOnly";
    private static final String KEY_STALE_SECONDS = "token.staleThresholdSeconds";
    private static final String KEY_MAX_TOKENS = "token.maxPerForm";
    private static final String KEY_IDENTITY_REGEX = "branch.identityFieldRegex";
    private static final String KEY_STRIP_REGEXES = "normalise.stripRegexes";
    private static final String KEY_DETECTIONS_PATH = "catalog.userDetectionsPath";
    private static final String KEY_UI_SHOW_INTRO = "ui.showIntro";
    private static final String KEY_UI_FILTER = "ui.filter";
    private static final String KEY_UI_ONLY_FINDINGS = "ui.onlyFindings";
    private static final String KEY_UI_PRESET = "ui.preset";
    private static final String KEY_UI_COLUMN_WIDTHS = "ui.columnWidths";

    public static final int DEFAULT_MAX_REQUESTS = 15;
    public static final int MAX_ALLOWED_REQUESTS = 100;
    public static final int DEFAULT_PACE_MILLIS = 200;
    public static final int MAX_PACE_MILLIS = 5000;
    public static final int DEFAULT_STALE_SECONDS = 120;
    public static final int DEFAULT_MAX_TOKENS_PER_FORM = 3;
    public static final int DEFAULT_MAX_REQUESTS_PER_RUN = 100;
    public static final int DEFAULT_MAX_REQUESTS_PER_HOST = 50;
    public static final int DEFAULT_HOST_COOLDOWN_MILLIS = 2000;
    public static final String DEFAULT_IDENTITY_REGEX = "(?i)(user|email|login|account|phone|msisdn)";

    private final File configFile;

    private final ZapXmlConfiguration config;

    private volatile boolean passiveEnabled = true;
    private volatile boolean testAbsent = true;
    private volatile boolean testEmpty = true;
    private volatile boolean testGarbage = true;
    private volatile boolean testReplay = true;
    private volatile boolean testCrossContext = true;
    private volatile boolean testStale = true;
    private volatile boolean testBranch = true;
    private volatile boolean testHoneypot = true;
    private volatile boolean testVerb = true;
    private volatile boolean testFamilyCorrupt = true;
    private volatile boolean testCrossSession = true;
    private volatile boolean testDoubleUse = true;
    private volatile int maxRequestsPerAction = DEFAULT_MAX_REQUESTS;
    private volatile int paceMillis = DEFAULT_PACE_MILLIS;
    private volatile boolean stopOnRateLimit = true;
    private volatile int maxRequestsPerRun = DEFAULT_MAX_REQUESTS_PER_RUN;
    private volatile int maxRequestsPerHost = DEFAULT_MAX_REQUESTS_PER_HOST;
    private volatile int hostCooldownMillis = DEFAULT_HOST_COOLDOWN_MILLIS;
    private volatile boolean requireScopeForRuns = false;
    private volatile boolean scopeOnlyCatalog = false;
    private volatile int staleThresholdSeconds = DEFAULT_STALE_SECONDS;
    private volatile int maxTokensPerForm = DEFAULT_MAX_TOKENS_PER_FORM;
    private volatile String identityFieldRegex = DEFAULT_IDENTITY_REGEX;
    private volatile List<String> stripRegexes = new ArrayList<>();
    private volatile String userDetectionsPath = "";
    private volatile boolean showIntro = true;
    private volatile String uiFilter = "";
    private volatile boolean uiOnlyFindings = false;
    private volatile String uiPreset = "FULL";
    private volatile String uiColumnWidths = "";

    public CaptchaConfig() {
        configFile = new File(new File(zapHome(), CONFIG_DIR), CONFIG_FILE);
        config = new ZapXmlConfiguration();
        config.setFile(configFile);
        config.setAutoSave(false);
        load();
    }

    private static String zapHome() {
        try {
            return Constant.getZapHome();
        } catch (RuntimeException e) {
            // Not inside a full ZAP instance (unit tests) — use the working directory.
            return ".";
        }
    }

    /** Loads configuration from disk, applying defaults for absent keys. */
    public final void load() {
        try {
            if (configFile.isFile()) {
                config.load();
            }
        } catch (ConfigurationException e) {
            LOGGER.warn("Could not load Crimson Captcha config, using defaults", e);
        }
        passiveEnabled = config.getBoolean(KEY_PASSIVE_ENABLED, true);
        testAbsent = config.getBoolean(KEY_TEST_ABSENT, true);
        testEmpty = config.getBoolean(KEY_TEST_EMPTY, true);
        testGarbage = config.getBoolean(KEY_TEST_GARBAGE, true);
        testReplay = config.getBoolean(KEY_TEST_REPLAY, true);
        testCrossContext = config.getBoolean(KEY_TEST_CROSS, true);
        testStale = config.getBoolean(KEY_TEST_STALE, true);
        testBranch = config.getBoolean(KEY_TEST_BRANCH, true);
        testHoneypot = config.getBoolean(KEY_TEST_HONEYPOT, true);
        testVerb = config.getBoolean(KEY_TEST_VERB, true);
        testFamilyCorrupt = config.getBoolean(KEY_TEST_FAMILY, true);
        testCrossSession = config.getBoolean(KEY_TEST_CROSS_SESSION, true);
        testDoubleUse = config.getBoolean(KEY_TEST_DOUBLE_USE, true);
        maxRequestsPerAction =
                clamp(config.getInt(KEY_MAX_REQUESTS, DEFAULT_MAX_REQUESTS), 1, MAX_ALLOWED_REQUESTS);
        paceMillis = clamp(config.getInt(KEY_PACE_MILLIS, DEFAULT_PACE_MILLIS), 0, MAX_PACE_MILLIS);
        stopOnRateLimit = config.getBoolean(KEY_STOP_ON_RATE_LIMIT, true);
        maxRequestsPerRun =
                clamp(config.getInt(KEY_MAX_REQUESTS_PER_RUN, DEFAULT_MAX_REQUESTS_PER_RUN), 1, 10000);
        maxRequestsPerHost =
                clamp(config.getInt(KEY_MAX_REQUESTS_PER_HOST, DEFAULT_MAX_REQUESTS_PER_HOST), 1, 5000);
        hostCooldownMillis =
                clamp(config.getInt(KEY_HOST_COOLDOWN_MILLIS, DEFAULT_HOST_COOLDOWN_MILLIS), 0, 60000);
        requireScopeForRuns = config.getBoolean(KEY_REQUIRE_SCOPE_RUNS, false);
        scopeOnlyCatalog = config.getBoolean(KEY_SCOPE_ONLY, false);
        staleThresholdSeconds = Math.max(10, config.getInt(KEY_STALE_SECONDS, DEFAULT_STALE_SECONDS));
        maxTokensPerForm = clamp(config.getInt(KEY_MAX_TOKENS, DEFAULT_MAX_TOKENS_PER_FORM), 1, 10);
        identityFieldRegex = config.getString(KEY_IDENTITY_REGEX, DEFAULT_IDENTITY_REGEX);
        stripRegexes = new ArrayList<>();
        for (Object value : config.getList(KEY_STRIP_REGEXES)) {
            if (value != null) {
                stripRegexes.add(String.valueOf(value));
            }
        }
        userDetectionsPath = config.getString(KEY_DETECTIONS_PATH, "");
        showIntro = config.getBoolean(KEY_UI_SHOW_INTRO, true);
        uiFilter = config.getString(KEY_UI_FILTER, "");
        uiOnlyFindings = config.getBoolean(KEY_UI_ONLY_FINDINGS, false);
        uiPreset = config.getString(KEY_UI_PRESET, "FULL");
        uiColumnWidths = config.getString(KEY_UI_COLUMN_WIDTHS, "");
    }

    /** Persists current values to disk. */
    public void save() {
        config.setProperty(KEY_PASSIVE_ENABLED, passiveEnabled);
        config.setProperty(KEY_TEST_ABSENT, testAbsent);
        config.setProperty(KEY_TEST_EMPTY, testEmpty);
        config.setProperty(KEY_TEST_GARBAGE, testGarbage);
        config.setProperty(KEY_TEST_REPLAY, testReplay);
        config.setProperty(KEY_TEST_CROSS, testCrossContext);
        config.setProperty(KEY_TEST_STALE, testStale);
        config.setProperty(KEY_TEST_BRANCH, testBranch);
        config.setProperty(KEY_TEST_HONEYPOT, testHoneypot);
        config.setProperty(KEY_TEST_VERB, testVerb);
        config.setProperty(KEY_TEST_FAMILY, testFamilyCorrupt);
        config.setProperty(KEY_TEST_CROSS_SESSION, testCrossSession);
        config.setProperty(KEY_TEST_DOUBLE_USE, testDoubleUse);
        config.setProperty(KEY_MAX_REQUESTS, maxRequestsPerAction);
        config.setProperty(KEY_PACE_MILLIS, paceMillis);
        config.setProperty(KEY_STOP_ON_RATE_LIMIT, stopOnRateLimit);
        config.setProperty(KEY_MAX_REQUESTS_PER_RUN, maxRequestsPerRun);
        config.setProperty(KEY_MAX_REQUESTS_PER_HOST, maxRequestsPerHost);
        config.setProperty(KEY_HOST_COOLDOWN_MILLIS, hostCooldownMillis);
        config.setProperty(KEY_REQUIRE_SCOPE_RUNS, requireScopeForRuns);
        config.setProperty(KEY_SCOPE_ONLY, scopeOnlyCatalog);
        config.setProperty(KEY_STALE_SECONDS, staleThresholdSeconds);
        config.setProperty(KEY_MAX_TOKENS, maxTokensPerForm);
        config.setProperty(KEY_IDENTITY_REGEX, identityFieldRegex);
        config.setProperty(KEY_STRIP_REGEXES, stripRegexes);
        config.setProperty(KEY_DETECTIONS_PATH, userDetectionsPath);
        config.setProperty(KEY_UI_SHOW_INTRO, showIntro);
        config.setProperty(KEY_UI_FILTER, uiFilter);
        config.setProperty(KEY_UI_ONLY_FINDINGS, uiOnlyFindings);
        config.setProperty(KEY_UI_PRESET, uiPreset);
        config.setProperty(KEY_UI_COLUMN_WIDTHS, uiColumnWidths);
        try {
            config.save();
        } catch (ConfigurationException e) {
            LOGGER.warn("Could not save Crimson Captcha config", e);
        }
    }

    private static int clamp(int v, int min, int max) {
        return Math.max(min, Math.min(max, v));
    }

    public boolean isPassiveEnabled() {
        return passiveEnabled;
    }

    public void setPassiveEnabled(boolean passiveEnabled) {
        this.passiveEnabled = passiveEnabled;
    }

    public boolean isTestAbsent() {
        return testAbsent;
    }

    public void setTestAbsent(boolean v) {
        this.testAbsent = v;
    }

    public boolean isTestEmpty() {
        return testEmpty;
    }

    public void setTestEmpty(boolean v) {
        this.testEmpty = v;
    }

    public boolean isTestGarbage() {
        return testGarbage;
    }

    public void setTestGarbage(boolean v) {
        this.testGarbage = v;
    }

    public boolean isTestReplay() {
        return testReplay;
    }

    public void setTestReplay(boolean v) {
        this.testReplay = v;
    }

    public boolean isTestCrossContext() {
        return testCrossContext;
    }

    public void setTestCrossContext(boolean v) {
        this.testCrossContext = v;
    }

    public boolean isTestStale() {
        return testStale;
    }

    public void setTestStale(boolean v) {
        this.testStale = v;
    }

    public boolean isTestBranch() {
        return testBranch;
    }

    public void setTestBranch(boolean v) {
        this.testBranch = v;
    }

    public boolean isTestHoneypot() {
        return testHoneypot;
    }

    public void setTestHoneypot(boolean v) {
        this.testHoneypot = v;
    }

    public boolean isTestVerb() {
        return testVerb;
    }

    public void setTestVerb(boolean v) {
        this.testVerb = v;
    }

    public boolean isTestFamilyCorrupt() {
        return testFamilyCorrupt;
    }

    public void setTestFamilyCorrupt(boolean v) {
        this.testFamilyCorrupt = v;
    }

    public boolean isTestCrossSession() {
        return testCrossSession;
    }

    public void setTestCrossSession(boolean v) {
        this.testCrossSession = v;
    }

    public boolean isTestDoubleUse() {
        return testDoubleUse;
    }

    public void setTestDoubleUse(boolean v) {
        this.testDoubleUse = v;
    }

    public int getMaxRequestsPerAction() {
        return maxRequestsPerAction;
    }

    public void setMaxRequestsPerAction(int v) {
        this.maxRequestsPerAction = clamp(v, 1, MAX_ALLOWED_REQUESTS);
    }

    /** Delay enforced between consecutive probe sends (0 disables pacing). */
    public int getPaceMillis() {
        return paceMillis;
    }

    public void setPaceMillis(int v) {
        this.paceMillis = clamp(v, 0, MAX_PACE_MILLIS);
    }

    /** Whether a rate-limited probe stops the remaining probes of the run. */
    public boolean isStopOnRateLimit() {
        return stopOnRateLimit;
    }

    public void setStopOnRateLimit(boolean v) {
        this.stopOnRateLimit = v;
    }

    public int getMaxRequestsPerRun() {
        return maxRequestsPerRun;
    }

    public void setMaxRequestsPerRun(int v) {
        this.maxRequestsPerRun = clamp(v, 1, 10000);
    }

    public int getMaxRequestsPerHost() {
        return maxRequestsPerHost;
    }

    public void setMaxRequestsPerHost(int v) {
        this.maxRequestsPerHost = clamp(v, 1, 5000);
    }

    public int getHostCooldownMillis() {
        return hostCooldownMillis;
    }

    public void setHostCooldownMillis(int v) {
        this.hostCooldownMillis = clamp(v, 0, 60000);
    }

    public boolean isRequireScopeForRuns() {
        return requireScopeForRuns;
    }

    public void setRequireScopeForRuns(boolean v) {
        this.requireScopeForRuns = v;
    }

    /** Whether passive cataloguing is restricted to in-scope targets. */
    public boolean isScopeOnlyCatalog() {
        return scopeOnlyCatalog;
    }

    public void setScopeOnlyCatalog(boolean v) {
        this.scopeOnlyCatalog = v;
    }

    public int getStaleThresholdSeconds() {
        return staleThresholdSeconds;
    }

    public void setStaleThresholdSeconds(int v) {
        this.staleThresholdSeconds = Math.max(10, v);
    }

    public int getMaxTokensPerForm() {
        return maxTokensPerForm;
    }

    public void setMaxTokensPerForm(int v) {
        this.maxTokensPerForm = clamp(v, 1, 10);
    }

    public String getIdentityFieldRegex() {
        return identityFieldRegex;
    }

    public void setIdentityFieldRegex(String regex) {
        this.identityFieldRegex = regex == null ? DEFAULT_IDENTITY_REGEX : regex;
    }

    /** Compiled identity-field pattern; falls back to the default when the regex is invalid. */
    public Pattern compiledIdentityPattern() {
        String regex = getIdentityFieldRegex();
        if (regex == null || regex.isBlank()) {
            regex = DEFAULT_IDENTITY_REGEX;
        }
        try {
            return Pattern.compile(regex);
        } catch (PatternSyntaxException e) {
            return Pattern.compile(DEFAULT_IDENTITY_REGEX);
        }
    }

    public List<String> getStripRegexes() {
        return new ArrayList<>(stripRegexes);
    }

    public void setStripRegexes(List<String> regexes) {
        this.stripRegexes = new ArrayList<>(regexes);
    }

    /** Compiled user strip patterns; invalid entries are skipped. */
    public List<Pattern> compiledStripPatterns() {
        List<Pattern> out = new ArrayList<>();
        for (String expr : getStripRegexes()) {
            if (expr == null || expr.isBlank()) {
                continue;
            }
            try {
                out.add(Pattern.compile(expr));
            } catch (PatternSyntaxException ignored) {
                // Skip invalid user regex.
            }
        }
        return out;
    }

    public String getUserDetectionsPath() {
        return userDetectionsPath;
    }

    public void setUserDetectionsPath(String path) {
        this.userDetectionsPath = path == null ? "" : path;
    }

    public boolean isShowIntro() {
        return showIntro;
    }

    public void setShowIntro(boolean v) {
        this.showIntro = v;
    }

    public String getUiFilter() {
        return uiFilter;
    }

    public void setUiFilter(String v) {
        this.uiFilter = v == null ? "" : v;
    }

    public boolean isUiOnlyFindings() {
        return uiOnlyFindings;
    }

    public void setUiOnlyFindings(boolean v) {
        this.uiOnlyFindings = v;
    }

    public String getUiPreset() {
        return uiPreset;
    }

    public void setUiPreset(String v) {
        this.uiPreset = v == null || v.isEmpty() ? "FULL" : v;
    }

    public String getUiColumnWidths() {
        return uiColumnWidths;
    }

    public void setUiColumnWidths(String v) {
        this.uiColumnWidths = v == null ? "" : v;
    }

    /** Resolves the user detections path, or {@code null} when unset/missing/invalid. */
    public Path userDetectionsFile() {
        String p = getUserDetectionsPath();
        if (p == null || p.isBlank()) {
            return null;
        }
        try {
            Path path = Path.of(p);
            return java.nio.file.Files.isRegularFile(path) ? path : null;
        } catch (java.nio.file.InvalidPathException e) {
            LOGGER.warn("Invalid user detections path: {}", p, e);
            return null;
        }
    }
}
