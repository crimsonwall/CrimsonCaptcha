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
package com.crimsonwall.crimsoncaptcha.api;

import com.crimsonwall.crimsoncaptcha.ExtensionCrimsonCaptcha;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.catalog.TriageStatus;
import com.crimsonwall.crimsoncaptcha.config.CaptchaConfig;
import com.crimsonwall.crimsoncaptcha.state.EvidenceExporter;
import com.crimsonwall.crimsoncaptcha.test.RunPolicy;
import com.crimsonwall.crimsoncaptcha.test.TestOutcome;
import com.crimsonwall.crimsoncaptcha.test.TestPreset;
import com.crimsonwall.crimsoncaptcha.test.TestRunResult;
import com.crimsonwall.crimsoncaptcha.test.TestingService;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import net.sf.json.JSONObject;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.api.ApiAction;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.extension.api.ApiImplementor;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.api.ApiResponseElement;
import org.zaproxy.zap.extension.api.ApiResponseList;
import org.zaproxy.zap.extension.api.ApiResponseSet;
import org.zaproxy.zap.extension.api.ApiView;

/**
 * ZAP API surface for CrimsonCaptcha: async test orchestration over the shared
 * {@link TestingService}, catalog/outcome views, status and configuration inspection.
 */
public final class CrimsonCaptchaAPI extends ApiImplementor {

    public static final String PREFIX = "crimsoncaptcha";

    public static final String ACTION_TEST = "test";
    public static final String ACTION_TEST_HOST = "testHost";
    public static final String ACTION_TEST_IN_SCOPE = "testInScope";
    public static final String ACTION_CANCEL = "cancel";
    public static final String ACTION_SET_BASELINE = "setBaseline";
    public static final String ACTION_SET_TRIAGE = "setTriage";
    public static final String ACTION_IMPORT_STATE = "importState";

    public static final String VIEW_CATALOG = "catalog";
    public static final String VIEW_OUTCOMES = "outcomes";
    public static final String VIEW_STATUS = "status";
    public static final String VIEW_CONFIG = "config";
    public static final String VIEW_EXPORT = "export";
    public static final String VIEW_EXPORT_STATE = "exportState";

    private static final String PARAM_KEY = "key";
    private static final String PARAM_HOST = "host";
    private static final String PARAM_PRESET = "preset";
    private static final String PARAM_DRY_RUN = "dryRun";
    private static final String PARAM_HISTORY_ID = "historyId";
    private static final String PARAM_STATUS = "status";
    private static final String PARAM_NOTE = "note";
    private static final String PARAM_STATE = "state";

    private final transient ExtensionCrimsonCaptcha extension;

    public CrimsonCaptchaAPI(ExtensionCrimsonCaptcha extension) {
        this.extension = extension;
        addApiAction(
                new ApiAction(
                        ACTION_TEST, List.of(), List.of(PARAM_KEY, PARAM_PRESET, PARAM_DRY_RUN)));
        addApiAction(
                new ApiAction(
                        ACTION_TEST_HOST,
                        List.of(PARAM_HOST),
                        List.of(PARAM_PRESET, PARAM_DRY_RUN)));
        addApiAction(
                new ApiAction(
                        ACTION_TEST_IN_SCOPE, List.of(), List.of(PARAM_PRESET, PARAM_DRY_RUN)));
        addApiAction(new ApiAction(ACTION_CANCEL));
        addApiAction(new ApiAction(ACTION_SET_BASELINE, List.of(PARAM_HISTORY_ID)));
        addApiAction(
                new ApiAction(
                        ACTION_SET_TRIAGE,
                        List.of(PARAM_KEY, PARAM_STATUS),
                        List.of(PARAM_NOTE)));
        addApiAction(new ApiAction(ACTION_IMPORT_STATE, List.of(PARAM_STATE)));

        addApiView(new ApiView(VIEW_CATALOG));
        addApiView(new ApiView(VIEW_OUTCOMES, List.of(), List.of(PARAM_KEY)));
        addApiView(new ApiView(VIEW_STATUS));
        addApiView(new ApiView(VIEW_CONFIG));
        addApiView(new ApiView(VIEW_EXPORT));
        addApiView(new ApiView(VIEW_EXPORT_STATE));
    }

    @Override
    public String getPrefix() {
        return PREFIX;
    }

    @Override
    public ApiResponse handleApiAction(String name, JSONObject params) throws ApiException {
        switch (name) {
            case ACTION_TEST:
                {
                    String key = getParam(params, PARAM_KEY, "");
                    List<FormControlRecord> records = new ArrayList<>();
                    if (key == null || key.isBlank()) {
                        records.addAll(extension.getControlStore().all());
                    } else {
                        FormControlRecord record = extension.getControlStore().get(key);
                        if (record == null) {
                            throw new ApiException(
                                    ApiException.Type.DOES_NOT_EXIST, "Unknown record key: " + key);
                        }
                        records.add(record);
                    }
                    if (records.isEmpty()) {
                        throw new ApiException(
                                ApiException.Type.DOES_NOT_EXIST, "No catalogued controls");
                    }
                    return startRun(records, params, true);
                }
            case ACTION_TEST_HOST:
                {
                    String host = getParam(params, PARAM_HOST, "");
                    if (host == null || host.isBlank()) {
                        throw new ApiException(
                                ApiException.Type.MISSING_PARAMETER, "host is required");
                    }
                    List<FormControlRecord> records = extension.getControlStore().byHost(host);
                    if (records.isEmpty()) {
                        throw new ApiException(
                                ApiException.Type.DOES_NOT_EXIST, "No controls for host " + host);
                    }
                    return startRun(records, params, true);
                }
            case ACTION_TEST_IN_SCOPE:
                {
                    List<FormControlRecord> records = new ArrayList<>();
                    for (FormControlRecord r : extension.getControlStore().all()) {
                        if (inScope(r.getActionUrl())) {
                            records.add(r);
                        }
                    }
                    if (records.isEmpty()) {
                        throw new ApiException(
                                ApiException.Type.DOES_NOT_EXIST,
                                "No in-scope catalogued controls");
                    }
                    return startRun(records, params, true);
                }
            case ACTION_CANCEL:
                extension.getTestingService().cancel();
                return ApiResponseElement.OK;
            case ACTION_SET_BASELINE:
                {
                    int historyId = getParam(params, PARAM_HISTORY_ID, -1);
                    if (historyId <= 0) {
                        throw new ApiException(
                                ApiException.Type.ILLEGAL_PARAMETER,
                                "historyId must be a positive history id");
                    }
                    try {
                        HttpMessage msg = new HistoryReference(historyId).getHttpMessage();
                        String key = extension.setHappyBaseline(msg);
                        if (key == null) {
                            throw new ApiException(
                                    ApiException.Type.ILLEGAL_PARAMETER,
                                    "History message does not map to a catalogued control");
                        }
                        return new ApiResponseElement("key", key);
                    } catch (ApiException e) {
                        throw e;
                    } catch (Exception e) {
                        throw new ApiException(
                                ApiException.Type.HREF_NOT_FOUND,
                                "Could not read history message " + historyId + ": " + e.getMessage());
                    }
                }
            case ACTION_IMPORT_STATE:
                {
                    String state = getParam(params, PARAM_STATE, "");
                    if (state == null || state.isBlank()) {
                        throw new ApiException(
                                ApiException.Type.MISSING_PARAMETER, "state is required");
                    }
                    int imported = extension.importStateJson(state);
                    if (imported < 0) {
                        throw new ApiException(
                                ApiException.Type.ILLEGAL_PARAMETER,
                                "state is not a valid Crimson Captcha run bundle");
                    }
                    return new ApiResponseElement("importedRecords", String.valueOf(imported));
                }
            case ACTION_SET_TRIAGE:
                {
                    String key = getParam(params, PARAM_KEY, "");
                    if (key == null || key.isBlank()) {
                        throw new ApiException(
                                ApiException.Type.MISSING_PARAMETER, "key is required");
                    }
                    FormControlRecord record = extension.getControlStore().get(key);
                    if (record == null) {
                        throw new ApiException(
                                ApiException.Type.DOES_NOT_EXIST, "Unknown record key: " + key);
                    }
                    String rawStatus = getParam(params, PARAM_STATUS, "");
                    TriageStatus status;
                    try {
                        status =
                                TriageStatus.valueOf(
                                        rawStatus.trim().toUpperCase(Locale.ROOT));
                    } catch (RuntimeException e) {
                        throw new ApiException(
                                ApiException.Type.ILLEGAL_PARAMETER,
                                "status must be one of OPEN, CONFIRMED, FALSE_POSITIVE, FIXED");
                    }
                    record.setTriageStatus(status);
                    String note = getParam(params, PARAM_NOTE, null);
                    if (note != null) {
                        record.setTriageNote(note);
                    }
                    extension.getControlStore().refresh();
                    extension.saveSessionStateSoon();
                    return new ApiResponseElement("triageStatus", status.name());
                }
            default:
                throw new ApiException(ApiException.Type.BAD_ACTION, name);
        }
    }

    private ApiResponse startRun(
            List<FormControlRecord> records, JSONObject params, boolean requireScope)
            throws ApiException {
        TestPreset preset = parsePreset(getParam(params, PARAM_PRESET, ""));
        boolean dryRun = getParam(params, PARAM_DRY_RUN, false);
        RunPolicy policy =
                RunPolicy.fromConfig(extension.getCaptchaConfig())
                        .withRequireScope(requireScope)
                        .withDryRun(dryRun);
        boolean started =
                extension
                        .getTestingService()
                        .startBatch(
                                records,
                                preset.tests(),
                                policy,
                                new TestingService.BatchListener() {
                                    @Override
                                    public void onFinished(TestingService.RunSummary summary) {
                                        extension.saveSessionStateSoon();
                                    }
                                });
        if (!started) {
            throw new ApiException(
                    ApiException.Type.SCAN_IN_PROGRESS, "A Crimson Captcha test run is already in progress");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", "started");
        out.put("records", records.size());
        out.put("preset", preset.name());
        out.put("dryRun", dryRun);
        return new ApiResponseSet<>("run", out);
    }

    private static TestPreset parsePreset(String value) throws ApiException {
        if (value == null || value.isBlank()) {
            return TestPreset.FULL;
        }
        String normalised = value.trim().toUpperCase(Locale.ROOT).replace('-', '_');
        try {
            return TestPreset.valueOf(normalised);
        } catch (IllegalArgumentException e) {
            throw new ApiException(
                    ApiException.Type.ILLEGAL_PARAMETER,
                    "preset must be one of QUICK, TOKEN_LIFECYCLE, FULL");
        }
    }

    private static boolean inScope(String url) {
        try {
            if (Control.getSingleton() == null) {
                return true;
            }
            return Model.getSingleton().getSession().isInScope(url);
        } catch (RuntimeException e) {
            return false;
        }
    }

    @Override
    public ApiResponse handleApiView(String name, JSONObject params) throws ApiException {
        switch (name) {
            case VIEW_CATALOG:
                return catalogView();
            case VIEW_OUTCOMES:
                return outcomesView(getParam(params, PARAM_KEY, ""));
            case VIEW_STATUS:
                return statusView();
            case VIEW_CONFIG:
                return configView();
            case VIEW_EXPORT:
                return new ApiResponseElement(
                        VIEW_EXPORT,
                        EvidenceExporter.toJson(
                                extension.getControlStore().all(),
                                extension.getTestingService().snapshotResults(),
                                extension.getTokenStore(),
                                extension.getCaptchaConfig()));
            case VIEW_EXPORT_STATE:
                return new ApiResponseElement(VIEW_EXPORT_STATE, extension.exportStateJson());
            default:
                throw new ApiException(ApiException.Type.BAD_VIEW, name);
        }
    }

    private ApiResponse catalogView() {
        ApiResponseList list = new ApiResponseList(VIEW_CATALOG);
        for (FormControlRecord record : extension.getControlStore().all()) {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("key", record.getKey());
            o.put("host", record.getHost());
            o.put("action", record.getActionUrl());
            o.put("method", record.getMethod());
            o.put("vendor", record.getVendorName());
            o.put("family", record.getFamily() == null ? "" : record.getFamily().name());
            o.put("tokenField", record.getTokenField() == null ? "" : record.getTokenField());
            o.put("tokenHeader", record.getTokenHeader() == null ? "" : record.getTokenHeader());
            o.put("tokenCookie", record.getTokenCookie() == null ? "" : record.getTokenCookie());
            o.put("reportOnly", String.valueOf(record.isReportOnly()));
            o.put("baseline", record.getHappyFingerprint() == null ? "NONE" : "READY");
            o.put(
                    "baselineSource",
                    record.getBaselineSource() == null ? "" : record.getBaselineSource().name());
            o.put("findings", String.join(",", record.getFindings()));
            o.put("triageStatus", record.getTriageStatus().name());
            o.put("triageNote", record.getTriageNote());
            o.put("lastTestSummary", record.getLastTestSummary());
            o.put("previousLastTestSummary", record.getPreviousLastTestSummary());
            o.put("probeMode", record.getVendorId().isEmpty() ? "" : extension.getCatalog()
                    .byId(record.getVendorId())
                    .map(com.crimsonwall.crimsoncaptcha.catalog.VendorDefinition::getProbeMode)
                    .orElse(""));
            list.addItem(new ApiResponseSet<Object>("record", o));
        }
        return list;
    }

    private ApiResponse outcomesView(String key) throws ApiException {
        TestingService service = extension.getTestingService();
        if (key != null && !key.isBlank()) {
            TestRunResult result = service.getResult(key);
            if (result == null) {
                throw new ApiException(
                        ApiException.Type.DOES_NOT_EXIST, "No stored outcomes for key: " + key);
            }
            ApiResponseList list = new ApiResponseList(VIEW_OUTCOMES);
            for (TestOutcome outcome : result.getOutcomes()) {
                Map<String, Object> o = new LinkedHashMap<>();
                o.put("test", outcome.getTestType().name());
                o.put("label", outcome.getLabel());
                o.put("skipped", String.valueOf(outcome.isSkipped()));
                o.put("verdict", outcome.getVerdict() == null ? "" : outcome.getVerdict().name());
                o.put("finding", outcome.getFinding() == null ? "" : outcome.getFinding().name());
                o.put("response", outcome.getResponseSummary());
                o.put("note", outcome.getNote());
                o.put("skipReason", outcome.getSkipReason());
                list.addItem(new ApiResponseSet<Object>("outcome", o));
            }
            return list;
        }
        ApiResponseList list = new ApiResponseList(VIEW_OUTCOMES);
        for (Map.Entry<String, TestRunResult> e : service.snapshotResults().entrySet()) {
            TestRunResult r = e.getValue();
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("key", e.getKey());
            o.put("requestsSent", String.valueOf(r.getRequestsSent()));
            o.put("volumeCapped", String.valueOf(r.isVolumeCapped()));
            o.put("findings", r.getFindings().toString());
            o.put("outcomes", String.valueOf(r.getOutcomes().size()));
            o.put("summary", r.summary());
            list.addItem(new ApiResponseSet<Object>("result", o));
        }
        return list;
    }

    private ApiResponse statusView() {
        TestingService service = extension.getTestingService();
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("running", String.valueOf(service.isRunning()));
        o.put("records", String.valueOf(extension.getControlStore().size()));
        o.put("storedResults", String.valueOf(service.snapshotResults().size()));
        TestingService.RunSummary s = service.getLastSummary();
        if (s != null) {
            o.put("recordsCompleted", String.valueOf(s.getRecordsCompleted()));
            o.put("requestsSent", String.valueOf(s.getRequestsSent()));
            o.put("findings", String.valueOf(s.getTotalFindings()));
            o.put("high", String.valueOf(s.getHigh()));
            o.put("medium", String.valueOf(s.getMedium()));
            o.put("low", String.valueOf(s.getLow()));
            o.put("newFindings", String.valueOf(s.getNewFindings()));
            o.put("resolvedFindings", String.valueOf(s.getResolvedFindings()));
            o.put("cancelled", String.valueOf(s.isCancelled()));
            o.put("dryRun", String.valueOf(s.isDryRun()));
        }
        return new ApiResponseSet<>("status", o);
    }

    private ApiResponse configView() {
        CaptchaConfig c = extension.getCaptchaConfig();
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("maxRequestsPerAction", String.valueOf(c.getMaxRequestsPerAction()));
        o.put("maxRequestsPerRun", String.valueOf(c.getMaxRequestsPerRun()));
        o.put("maxRequestsPerHost", String.valueOf(c.getMaxRequestsPerHost()));
        o.put("paceMillis", String.valueOf(c.getPaceMillis()));
        o.put("hostCooldownMillis", String.valueOf(c.getHostCooldownMillis()));
        o.put("stopOnRateLimit", String.valueOf(c.isStopOnRateLimit()));
        o.put("requireScopeForRuns", String.valueOf(c.isRequireScopeForRuns()));
        o.put("staleThresholdSeconds", String.valueOf(c.getStaleThresholdSeconds()));
        o.put("maxTokensPerForm", String.valueOf(c.getMaxTokensPerForm()));
        o.put("identityFieldRegex", c.getIdentityFieldRegex());
        o.put("preset", c.getUiPreset());
        return new ApiResponseSet<>("config", o);
    }
}
