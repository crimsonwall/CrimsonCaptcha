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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsoncaptcha.catalog.ControlFamily;
import com.crimsonwall.crimsoncaptcha.catalog.ControlStore;
import com.crimsonwall.crimsoncaptcha.catalog.DetectionCatalog;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.config.CaptchaConfig;
import com.crimsonwall.crimsoncaptcha.test.ResponseComparator.Verdict;
import com.crimsonwall.crimsoncaptcha.token.TokenStore;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpHeaderField;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;

/**
 * Engine integration tests against an in-process HTTP fixture. Each fixture endpoint models one
 * enforcement shape (correctly enforced, client-only, unverified tokens, rate-limited, unguarded
 * alternate verb, CSRF-protected) and the tests assert the oracle reaches the matching verdict
 * through the real send path.
 */
class EngineIntegrationTest {

    private static final String TOKEN_FIELD = "g-recaptcha-response";
    private static final String GOOD_TOKEN = "GOODTOKEN1234567890";

    /** Tokens already spent at the single-use fixture endpoints. */
    private static final Set<String> SPENT = ConcurrentHashMap.newKeySet();

    /** Latest anti-CSRF value issued by the /csrf fixture (increments on every form GET). */
    private static final AtomicInteger CSRF_COUNTER = new AtomicInteger();

    private static HttpServer server;
    private static String base;

    @BeforeEach
    void resetFixtureState() {
        SPENT.clear();
    }

    @BeforeAll
    static void startFixture() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", EngineIntegrationTest::handle);
        server.setExecutor(null);
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterAll
    static void stopFixture() {
        server.stop(0);
    }

    // --- fixtures --------------------------------------------------------------

    private static void handle(HttpExchange ex) throws IOException {
        String path = ex.getRequestURI().getPath();
        boolean rawBodyPath = "/json".equals(path) || "/multipart".equals(path);
        LinkedHashMap<String, String> p = rawBodyPath ? new LinkedHashMap<>() : params(ex);
        switch (path) {
            case "/enforced":
                {
                    // Correct control: verified, single-use tokens only.
                    String t = p.get(TOKEN_FIELD);
                    if (t == null || t.isEmpty() || !GOOD_TOKEN.equals(t) || SPENT.contains(t)) {
                        respond(ex, 403, "captcha required", "text/plain");
                    } else {
                        SPENT.add(t);
                        respond(ex, 200, "{\"ok\":true}", "application/json");
                    }
                    break;
                }
            case "/clientonly":
                // Widget on the page, nothing on the server.
                respond(ex, 200, "{\"ok\":true}", "application/json");
                break;
            case "/gap":
                {
                    // Presence-only check: any non-empty token value passes.
                    String t = p.get(TOKEN_FIELD);
                    if (t == null || t.isEmpty()) {
                        respond(ex, 403, "captcha required", "text/plain");
                    } else {
                        respond(ex, 200, "{\"ok\":true}", "application/json");
                    }
                    break;
                }
            case "/ratelimited":
                respond(ex, 429, "too many requests", "text/plain");
                break;
            case "/verbgap":
                if ("GET".equals(ex.getRequestMethod())) {
                    // The alternate verb skips the challenge entirely.
                    respond(ex, 200, "{\"ok\":true}", "application/json");
                } else {
                    String t = p.get(TOKEN_FIELD);
                    if (t == null || !GOOD_TOKEN.equals(t)) {
                        respond(ex, 403, "captcha required", "text/plain");
                    } else {
                        respond(ex, 200, "{\"ok\":true}", "application/json");
                    }
                }
                break;
            case "/csrf":
                {
                    // Session-bound CSRF: the refresh fetch must preserve the template cookies.
                    String cookie = ex.getRequestHeaders().getFirst("Cookie");
                    boolean hasSession = cookie != null && cookie.contains("sess=abc");
                    if ("GET".equals(ex.getRequestMethod())) {
                        if (!hasSession) {
                            respond(ex, 400, "no session", "text/plain");
                            break;
                        }
                        String form =
                                "<html><body><form method=\"POST\" action=\"/csrf\">"
                                        + "<input type=\"hidden\" name=\"csrf_token\" value=\"csrf"
                                        + CSRF_COUNTER.incrementAndGet()
                                        + "\">"
                                        + "<input type=\"text\" name=\"username\" value=\"alice\">"
                                        + "<input type=\"hidden\" name=\""
                                        + TOKEN_FIELD
                                        + "\" value=\"\">"
                                        + "</form></body></html>";
                        respond(ex, 200, form, "text/html");
                    } else {
                        // Correct control behind a fresh-CSRF gate: without refresh every probe
                        // would land on the 400 branch and mask the challenge layer entirely.
                        String csrf = p.get("csrf_token");
                        String t = p.get(TOKEN_FIELD);
                        if (!hasSession
                                || csrf == null
                                || !csrf.equals("csrf" + CSRF_COUNTER.get())) {
                            respond(ex, 400, "csrf rejected", "text/plain");
                        } else if (t == null || !GOOD_TOKEN.equals(t) || SPENT.contains(t)) {
                            respond(ex, 403, "captcha required", "text/plain");
                        } else {
                            SPENT.add(t);
                            respond(ex, 200, "{\"ok\":true}", "application/json");
                        }
                    }
                    break;
                }
            case "/reusable":
                {
                    // Token is never marked single-use: any non-empty token is accepted.
                    String t = p.get(TOKEN_FIELD);
                    if (t == null || t.isEmpty()) {
                        respond(ex, 403, "captcha required", "text/plain");
                    } else {
                        respond(ex, 200, "{\"ok\":true}", "application/json");
                    }
                    break;
                }
            case "/branch":
                {
                    String t = p.get(TOKEN_FIELD);
                    if (t == null || t.isEmpty()) {
                        String user = p.get("username");
                        if ("alice".equals(user)) {
                            respond(ex, 200, "account exists", "text/plain");
                        } else {
                            respond(ex, 200, "no such account", "text/plain");
                        }
                    } else if (GOOD_TOKEN.equals(t)) {
                        respond(ex, 200, "welcome alice", "text/plain");
                    } else {
                        respond(ex, 403, "captcha required", "text/plain");
                    }
                    break;
                }
            case "/geetest":
                {
                    // GeeTest-style triple must be accepted as a coherent tuple.
                    String challenge = p.get("geetest_challenge");
                    String validate = p.get("geetest_validate");
                    String seccode = p.get("geetest_seccode");
                    if ("GOODCHAL".equals(challenge)
                            && "GOODVAL".equals(validate)
                            && "GOODSEC".equals(seccode)) {
                        respond(ex, 200, "{\"ok\":true}", "application/json");
                    } else {
                        respond(ex, 403, "captcha required", "text/plain");
                    }
                    break;
                }
            case "/timetrap":
                if ("GET".equals(ex.getRequestMethod())) {
                    respond(
                            ex,
                            200,
                            "<html><body><form method=\"POST\" action=\"/timetrap\">"
                                    + "<input type=\"text\" name=\"username\" value=\"alice\">"
                                    + "<input type=\"hidden\" name=\"form_time\" value=\""
                                    + (System.currentTimeMillis() / 1000)
                                    + "\"></form></body></html>",
                            "text/html");
                } else if ("0".equals(p.get("form_time"))) {
                    // Decorative time trap: expired timestamp is still processed.
                    respond(ex, 200, "{\"ok\":true}", "application/json");
                } else {
                    respond(ex, 200, "{\"ok\":true}", "application/json");
                }
                break;
            case "/honeypot":
                // Decorative honeypot: the website field is never validated server-side.
                respond(ex, 200, "{\"ok\":true}", "application/json");
                break;
            case "/cookie":
                {
                    String cookie = ex.getRequestHeaders().getFirst("Cookie");
                    boolean others = cookie != null && cookie.contains("other=1") && cookie.contains("keep=2");
                    String t = cookieValue(cookie, "aws-waf-token");
                    if (others && "GOODTOKEN".equals(t)) {
                        respond(ex, 200, "{\"ok\":true}", "application/json");
                    } else {
                        respond(ex, 403, "captcha required", "text/plain");
                    }
                    break;
                }
            case "/header":
                {
                    String t = ex.getRequestHeaders().getFirst("x-aws-waf-token");
                    if ("GOODTOKEN".equals(t)) {
                        respond(ex, 200, "{\"ok\":true}", "application/json");
                    } else {
                        respond(ex, 403, "captcha required", "text/plain");
                    }
                    break;
                }
            case "/json":
                {
                    String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                    String t = null;
                    try {
                        org.json.JSONObject json = new org.json.JSONObject(body);
                        org.json.JSONObject data = json.optJSONObject("data");
                        t = data == null ? null : data.optString("recaptcha_token", null);
                    } catch (RuntimeException ignored) {
                        // Invalid JSON is treated as a blocked request.
                    }
                    if ("GOODTOKEN".equals(t)) {
                        respond(ex, 200, "{\"ok\":true}", "application/json");
                    } else {
                        respond(ex, 403, "captcha required", "text/plain");
                    }
                    break;
                }
            case "/getform":
                {
                    if ("GET".equals(ex.getRequestMethod())
                            && "GOODTOKEN".equals(p.get("captcha"))) {
                        respond(ex, 200, "{\"ok\":true}", "application/json");
                    } else {
                        respond(ex, 403, "captcha required", "text/plain");
                    }
                    break;
                }
            case "/geetest-lax":
                {
                    // Lax validation: only checks the first tuple member.
                    if ("GOODCHAL".equals(p.get("geetest_challenge"))) {
                        respond(ex, 200, "{\"ok\":true}", "application/json");
                    } else {
                        respond(ex, 403, "captcha required", "text/plain");
                    }
                    break;
                }
            case "/geetest4":
                {
                    if ("GOOD1".equals(p.get("captcha_output"))
                            && "GOOD2".equals(p.get("lot_number"))
                            && "GOOD3".equals(p.get("pass_token"))
                            && "GOOD4".equals(p.get("gen_time"))) {
                        respond(ex, 200, "{\"ok\":true}", "application/json");
                    } else {
                        respond(ex, 403, "captcha required", "text/plain");
                    }
                    break;
                }
            case "/captcha-honeypot":
                {
                    String t = p.get(TOKEN_FIELD);
                    if (GOOD_TOKEN.equals(t)) {
                        // Token accepted; honeypot field is ignored server-side.
                        respond(ex, 200, "{\"ok\":true}", "application/json");
                    } else {
                        respond(ex, 403, "captcha required", "text/plain");
                    }
                    break;
                }
            case "/multipart":
                {
                    String body =
                            new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                    if (body.contains("name=\"username\"")
                            && body.contains("alice")
                            && body.contains("GOODTOKEN")) {
                        respond(ex, 200, "{\"ok\":true}", "application/json");
                    } else {
                        respond(ex, 403, "captcha required", "text/plain");
                    }
                    break;
                }
            case "/challenge403":
                ex.getResponseHeaders().set("cf-mitigated", "challenge");
                respond(ex, 403, "Just a moment...", "text/html");
                break;
            case "/authloss":
                {
                    String t = p.get(TOKEN_FIELD);
                    if ("GOODTOKEN".equals(t) && !SPENT.contains(t)) {
                        SPENT.add(t);
                        respond(ex, 200, "{\"ok\":true}", "application/json");
                    } else {
                        ex.getResponseHeaders().set("Location", "/login");
                        respond(ex, 302, "", "text/plain");
                    }
                    break;
                }
            default:
                respond(ex, 404, "{\"error\":\"not found\"}", "application/json");
                break;
        }
    }

    private static String cookieValue(String cookieHeader, String name) {
        if (cookieHeader == null) {
            return null;
        }
        for (String part : cookieHeader.split(";")) {
            String p = part.trim();
            int eq = p.indexOf('=');
            if (eq > 0 && p.substring(0, eq).trim().equals(name)) {
                return p.substring(eq + 1).trim();
            }
        }
        return null;
    }

    private static LinkedHashMap<String, String> params(HttpExchange ex) throws IOException {
        if ("GET".equals(ex.getRequestMethod())) {
            return RequestMutator.parseQuery(ex.getRequestURI().getRawQuery());
        }
        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        return RequestMutator.parseQuery(body);
    }

    private static void respond(HttpExchange ex, int status, String body, String contentType)
            throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    // --- send path -------------------------------------------------------------

    /** Sends the message over a real HttpURLConnection and fills in its response. */
    private static void httpSend(HttpMessage msg) throws Exception {
        URL url = java.net.URI.create(msg.getRequestHeader().getURI().toString()).toURL();
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setInstanceFollowRedirects(false);
        conn.setConnectTimeout(5000);
        conn.setReadTimeout(5000);
        conn.setRequestMethod(msg.getRequestHeader().getMethod());
        for (HttpHeaderField h : msg.getRequestHeader().getHeaders()) {
            if (h.getName().equalsIgnoreCase("Host")
                    || h.getName().equalsIgnoreCase("Content-Length")) {
                continue;
            }
            conn.setRequestProperty(h.getName(), h.getValue());
        }
        String body = msg.getRequestBody() == null ? "" : msg.getRequestBody().toString();
        if (!body.isEmpty()) {
            conn.setDoOutput(true);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(body.getBytes(StandardCharsets.UTF_8));
            }
        }

        int status = conn.getResponseCode();
        String reason = conn.getResponseMessage() == null ? "X" : conn.getResponseMessage();
        StringBuilder head =
                new StringBuilder("HTTP/1.1 ")
                        .append(status)
                        .append(' ')
                        .append(reason)
                        .append("\r\n");
        for (Map.Entry<String, List<String>> e : conn.getHeaderFields().entrySet()) {
            if (e.getKey() == null) {
                continue; // status line
            }
            for (String v : e.getValue()) {
                if (e.getKey().equalsIgnoreCase("Transfer-Encoding")
                        || e.getKey().equalsIgnoreCase("Content-Length")) {
                    continue;
                }
                head.append(e.getKey()).append(": ").append(v).append("\r\n");
            }
        }
        head.append("\r\n");
        InputStream in = status >= 400 ? conn.getErrorStream() : conn.getInputStream();
        String respBody = in == null ? "" : new String(in.readAllBytes(), StandardCharsets.UTF_8);
        conn.disconnect();

        msg.setResponseHeader(head.toString());
        msg.getResponseBody().setBody(respBody);
    }

    // --- helpers ---------------------------------------------------------------

    private static CaptchaConfig testConfig() {
        CaptchaConfig config = new CaptchaConfig();
        config.setPaceMillis(0);
        config.setMaxRequestsPerAction(15);
        config.setStopOnRateLimit(true);
        return config;
    }

    private static HttpMessage template(String url, LinkedHashMap<String, String> fields)
            throws Exception {
        HttpRequestHeader header =
                new HttpRequestHeader("POST", new URI(url, true), HttpHeader.HTTP11);
        HttpMessage msg = new HttpMessage(header);
        msg.getRequestHeader().setHeader("Content-Type", "application/x-www-form-urlencoded");
        msg.getRequestBody().setBody(RequestMutator.encode(fields));
        return msg;
    }

    private static FormControlRecord formRecord(
            String path, LinkedHashMap<String, String> fields) throws Exception {
        String url = base + path;
        FormControlRecord record =
                new FormControlRecord(
                        "POST " + url, "127.0.0.1", url, "POST", ControlFamily.VENDOR_CHALLENGE);
        record.setVendorId("recaptcha-v2");
        record.setVendorName("Google reCAPTCHA v2");
        record.setTokenField(TOKEN_FIELD);
        record.setFields(new LinkedHashMap<>(fields));
        record.setBodyType(FormControlRecord.BodyType.FORM);
        record.setRequestTemplate(template(url, fields));
        return record;
    }

    private static TestRunResult run(
            FormControlRecord record, TokenStore tokens, ResponseComparator comparator)
            throws Exception {
        return run(record, tokens, comparator, testConfig(), EnumSet.allOf(TestType.class), null);
    }

    private static TestRunResult run(
            FormControlRecord record,
            TokenStore tokens,
            ResponseComparator comparator,
            CaptchaConfig config,
            EnumSet<TestType> selected,
            CaptchaTestEngine.RequestSender sender)
            throws Exception {
        CaptchaTestEngine engine =
                new CaptchaTestEngine(
                        config,
                        DetectionCatalog.loadDefault(),
                        tokens,
                        sender == null ? EngineIntegrationTest::httpSend : sender,
                        comparator);
        return engine.run(record, selected);
    }

    /** One genuine submission: spends the token at the fixture, records the happy fingerprint. */
    private static void genuineSubmission(
            FormControlRecord record, TokenStore tokens, ResponseComparator comparator)
            throws Exception {
        HttpMessage msg = record.getRequestTemplate().cloneAll();
        httpSend(msg);
        record.setHappyFingerprint(comparator.fingerprint(msg));
        tokens.capture(record.getKey(), GOOD_TOKEN, 1);
    }

    private static TestOutcome outcomeOf(TestRunResult result, TestType type) {
        for (TestOutcome o : result.getOutcomes()) {
            if (o.getTestType() == type) {
                return o;
            }
        }
        return null;
    }

    private static String dump(TestRunResult result) {
        StringBuilder sb = new StringBuilder();
        for (TestOutcome o : result.getOutcomes()) {
            sb.append(o).append("; ");
        }
        return sb.toString();
    }

    // --- tests -----------------------------------------------------------------

    @Test
    void correctlyEnforcedActionYieldsNoFindings() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        FormControlRecord record = formRecord("/enforced", fields());
        genuineSubmission(record, tokens, comparator);

        TestRunResult result = run(record, tokens, comparator);

        assertTrue(result.getFindings().isEmpty(), () -> dump(result));
        TestOutcome absent = outcomeOf(result, TestType.TOKEN_ABSENT);
        assertNotNull(absent);
        assertFalse(absent.isSkipped());
        assertEquals(Verdict.MATCHES_BLOCKED, absent.getVerdict());
        TestOutcome replay = outcomeOf(result, TestType.TOKEN_REPLAY);
        assertNotNull(replay);
        assertEquals(Verdict.MATCHES_BLOCKED, replay.getVerdict());
        TestOutcome verb = outcomeOf(result, TestType.VERB_ALTERNATE);
        assertNotNull(verb);
        assertEquals(Verdict.MATCHES_BLOCKED, verb.getVerdict());
    }

    @Test
    void clientOnlyEnforcementIsDetectedAndStopsTheRun() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        FormControlRecord record = formRecord("/clientonly", fields());
        genuineSubmission(record, tokens, comparator);

        TestRunResult result = run(record, tokens, comparator);

        assertTrue(result.getFindings().contains(com.crimsonwall.crimsoncaptcha.alert.FindingType.CLIENT_ONLY_ENFORCEMENT));
        // The run stops after the absent probe: nothing more to learn.
        assertEquals(1, result.getRequestsSent());
        assertEquals(1, result.getOutcomes().size());
    }

    @Test
    void acceptedGarbageTokenReportsVerificationGap() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        FormControlRecord record = formRecord("/gap", fields());
        genuineSubmission(record, tokens, comparator);

        TestRunResult result = run(record, tokens, comparator);

        assertTrue(
                result.getFindings()
                        .contains(com.crimsonwall.crimsoncaptcha.alert.FindingType.VERIFICATION_GAP),
                () -> dump(result));
        TestOutcome empty = outcomeOf(result, TestType.TOKEN_EMPTY);
        assertNotNull(empty);
        assertEquals(Verdict.MATCHES_BLOCKED, empty.getVerdict());
        TestOutcome garbage = outcomeOf(result, TestType.TOKEN_GARBAGE);
        assertNotNull(garbage);
        assertEquals(Verdict.MATCHES_HAPPY, garbage.getVerdict());
    }

    @Test
    void rateLimitedProbeIsInconclusiveAndSetsNoBaseline() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        FormControlRecord record = formRecord("/ratelimited", fields());

        TestRunResult result = run(record, tokens, comparator);

        assertTrue(result.getFindings().isEmpty(), () -> dump(result));
        TestOutcome absent = outcomeOf(result, TestType.TOKEN_ABSENT);
        assertNotNull(absent);
        assertEquals(Verdict.INCONCLUSIVE, absent.getVerdict());
        assertTrue(absent.getNote().contains("rate-limited"), absent.getNote());
        // Stop-on-rate-limit is enabled by default: only the throttled probe is sent.
        assertEquals(1, result.getRequestsSent(), () -> dump(result));
    }

    @Test
    void unguardedAlternateVerbReportsVerbGap() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        FormControlRecord record = formRecord("/verbgap", fields());
        genuineSubmission(record, tokens, comparator);

        TestRunResult result = run(record, tokens, comparator);

        assertTrue(
                result.getFindings()
                        .contains(com.crimsonwall.crimsoncaptcha.alert.FindingType.VERB_GUARD_GAP),
                () -> dump(result));
        TestOutcome verb = outcomeOf(result, TestType.VERB_ALTERNATE);
        assertNotNull(verb);
        assertEquals(Verdict.MATCHES_HAPPY, verb.getVerdict());
    }

    @Test
    void csrfRefreshProducesCleanBlockedBaseline() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        // Template carries a stale CSRF value; without refresh every probe would hit the CSRF
        // layer (400) instead of the challenge layer (403).
        FormControlRecord record = formRecord("/csrf", fieldsWithStaleCsrf());
        record.getRequestTemplate().getRequestHeader().setHeader("Cookie", "sess=abc");

        TestRunResult result = run(record, tokens, comparator);

        // One request is the form re-fetch that refreshes the CSRF token.
        assertTrue(result.getRequestsSent() >= 2);
        assertTrue(result.getFindings().isEmpty(), () -> dump(result));
        TestOutcome absent = outcomeOf(result, TestType.TOKEN_ABSENT);
        assertNotNull(absent);
        assertFalse(absent.isSkipped());
        assertTrue(absent.getResponseSummary().startsWith("HTTP 403"), absent.getResponseSummary());
        assertFalse(absent.getResponseSummary().contains("400"), absent.getResponseSummary());
        assertEquals(Verdict.MATCHES_BLOCKED, absent.getVerdict());
    }

    private static FormControlRecord multipartRecord(boolean withFile) throws Exception {
        LinkedHashMap<String, String> fields = new LinkedHashMap<>();
        fields.put("username", "alice");
        fields.put("g-recaptcha-response", "GOODTOKEN");
        FormControlRecord record = formRecord("/multipart", fields);
        record.setBodyType(FormControlRecord.BodyType.MULTIPART);
        String boundary = "testbound";
        StringBuilder body = new StringBuilder();
        body.append("--")
                .append(boundary)
                .append("\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n");
        body.append("--")
                .append(boundary)
                .append("\r\nContent-Disposition: form-data; name=\"g-recaptcha-response\"\r\n\r\nGOODTOKEN\r\n");
        if (withFile) {
            body.append("--")
                    .append(boundary)
                    .append("\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"a.txt\"\r\n\r\ndata\r\n");
        }
        body.append("--").append(boundary).append("--\r\n");
        HttpMessage template =
                new HttpMessage(
                        new HttpRequestHeader(
                                "POST " + base + "/multipart HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: multipart/form-data; boundary="
                                        + boundary));
        template.getRequestBody().setBody(body.toString());
        record.setRequestTemplate(template);
        return record;
    }

    @Test
    void multipartTextTokenIsMutatedAndReplayed() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        FormControlRecord record = multipartRecord(false);
        HttpMessage genuine = record.getRequestTemplate().cloneAll();
        httpSend(genuine);
        assertEquals(200, genuine.getResponseHeader().getStatusCode());
        record.setHappyFingerprint(comparator.fingerprint(genuine));
        tokens.capture(record.getKey(), "GOODTOKEN", 1);

        TestRunResult result = run(record, tokens, comparator);

        TestOutcome absent = outcomeOf(result, TestType.TOKEN_ABSENT);
        assertNotNull(absent);
        assertEquals(Verdict.MATCHES_BLOCKED, absent.getVerdict());
        TestOutcome replay = outcomeOf(result, TestType.TOKEN_REPLAY);
        assertNotNull(replay);
        assertEquals(Verdict.MATCHES_HAPPY, replay.getVerdict());
    }

    @Test
    void multipartWithFilePartFailsClosed() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        FormControlRecord record = multipartRecord(true);
        HttpMessage genuine = record.getRequestTemplate().cloneAll();
        httpSend(genuine);
        record.setHappyFingerprint(comparator.fingerprint(genuine));
        tokens.capture(record.getKey(), "GOODTOKEN", 1);

        TestRunResult result = run(record, tokens, comparator);

        assertTrue(result.getFindings().isEmpty(), () -> dump(result));
        TestOutcome absent = outcomeOf(result, TestType.TOKEN_ABSENT);
        assertNotNull(absent);
        assertTrue(absent.isSkipped());
        assertTrue(absent.getSkipReason().contains("could not remove token carrier"));
        assertEquals(0, result.getRequestsSent());
    }

    @Test
    void noHappyBaselineNeverRaisesAConfirmedFinding() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        // No genuineSubmission(): the record has no happy baseline yet.
        FormControlRecord record = formRecord("/clientonly", fields());

        TestRunResult result = run(record, tokens, comparator);

        assertTrue(result.getFindings().isEmpty(), () -> dump(result));
        TestOutcome absent = outcomeOf(result, TestType.TOKEN_ABSENT);
        assertNotNull(absent);
        assertEquals(Verdict.POSSIBLE_BYPASS, absent.getVerdict());
        assertNull(absent.getFinding());
        assertTrue(absent.getNote().contains("No happy-path baseline"), absent.getNote());
    }

    @Test
    void acceptedReplayedTokenReportsTokenReuse() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        FormControlRecord record = formRecord("/reusable", fields());
        genuineSubmission(record, tokens, comparator);

        TestRunResult result = run(record, tokens, comparator);

        assertTrue(
                result.getFindings()
                        .contains(com.crimsonwall.crimsoncaptcha.alert.FindingType.TOKEN_REUSE_ACCEPTED),
                () -> dump(result));
        assertTrue(
                result.getOutcomes().stream()
                        .anyMatch(
                                o ->
                                        o.getTestType() == TestType.TOKEN_DOUBLE_USE
                                                && o.getVerdict() == Verdict.MATCHES_HAPPY
                                                && o.getFinding()
                                                        == com.crimsonwall.crimsoncaptcha.alert.FindingType
                                                                .TOKEN_REUSE_ACCEPTED),
                () -> dump(result));
    }

    @Test
    void branchGapIsAttachedToSingleOutcome() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        FormControlRecord record = formRecord("/branch", fields());
        genuineSubmission(record, tokens, comparator);

        TestRunResult result = run(record, tokens, comparator);

        assertTrue(
                result.getFindings()
                        .contains(com.crimsonwall.crimsoncaptcha.alert.FindingType.BRANCH_GAP),
                () -> dump(result));
        int randomOutcomes = 0;
        for (TestOutcome o : result.getOutcomes()) {
            if (o.getTestType() == TestType.BRANCH_RANDOM) {
                randomOutcomes++;
                assertNotNull(o.getFinding());
                assertFalse(o.getResponseSummary().isEmpty());
            }
        }
        assertEquals(1, randomOutcomes, () -> dump(result));
    }

    @Test
    void geetestFamilyIsMutatedAsACoherentTuple() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        LinkedHashMap<String, String> fields = new LinkedHashMap<>();
        fields.put("username", "alice");
        fields.put("geetest_challenge", "GOODCHAL");
        fields.put("geetest_validate", "GOODVAL");
        fields.put("geetest_seccode", "GOODSEC");
        FormControlRecord record = formRecord("/geetest", fields);
        record.setVendorId("geetest");
        record.setVendorName("GeeTest");
        record.setTokenField("geetest_challenge");
        // Genuine submission with the full tuple.
        HttpMessage genuine = record.getRequestTemplate().cloneAll();
        httpSend(genuine);
        record.setHappyFingerprint(comparator.fingerprint(genuine));
        LinkedHashMap<String, String> tuple = new LinkedHashMap<>();
        tuple.put("geetest_challenge", "GOODCHAL");
        tuple.put("geetest_validate", "GOODVAL");
        tuple.put("geetest_seccode", "GOODSEC");
        tokens.capture(record.getKey(), "GOODCHAL", tuple, 1);

        TestRunResult result = run(record, tokens, comparator);

        assertTrue(
                result.getFindings()
                        .contains(com.crimsonwall.crimsoncaptcha.alert.FindingType.TOKEN_REUSE_ACCEPTED),
                () -> dump(result));
        TestOutcome replay = outcomeOf(result, TestType.TOKEN_REPLAY);
        assertNotNull(replay);
        assertEquals(Verdict.MATCHES_HAPPY, replay.getVerdict());
    }

    @Test
    void expiredTimeTrapAcceptedReportsDecorativeTimeTrap() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        LinkedHashMap<String, String> fields = new LinkedHashMap<>();
        fields.put("username", "alice");
        fields.put("form_time", "1758000000");
        FormControlRecord record = formRecord("/timetrap", fields);
        record.setTokenField(null);
        record.setTimeTrapFields(List.of("form_time"));
        record.setSourcePageUrl(base + "/timetrap");
        genuineSubmission(record, tokens, comparator);

        TestRunResult result = run(record, tokens, comparator);

        assertTrue(
                result.getFindings()
                        .contains(com.crimsonwall.crimsoncaptcha.alert.FindingType.DECORATIVE_TIME_TRAP),
                () -> dump(result));
        TestOutcome trap = outcomeOf(result, TestType.TIME_TRAP);
        assertNotNull(trap);
        assertEquals(Verdict.MATCHES_HAPPY, trap.getVerdict());
    }

    @Test
    void filledHoneypotAcceptedReportsDecorativeHoneypot() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        LinkedHashMap<String, String> fields = new LinkedHashMap<>();
        fields.put("username", "alice");
        fields.put("website", "");
        FormControlRecord record = formRecord("/honeypot", fields);
        record.setTokenField(null);
        record.setHoneypotFields(List.of("website"));
        genuineSubmission(record, tokens, comparator);

        TestRunResult result = run(record, tokens, comparator);

        assertTrue(
                result.getFindings()
                        .contains(com.crimsonwall.crimsoncaptcha.alert.FindingType.DECORATIVE_HONEYPOT),
                () -> dump(result));
        TestOutcome honey = outcomeOf(result, TestType.HONEYPOT_FILLED);
        assertNotNull(honey);
        assertEquals(Verdict.MATCHES_HAPPY, honey.getVerdict());
    }

    private static FormControlRecord carrierRecord(
            String path, String method, LinkedHashMap<String, String> fields) throws Exception {
        FormControlRecord record = formRecord(path, fields);
        if ("GET".equals(method)) {
            record = new FormControlRecord(
                    ControlStore.keyFor("GET", base + path),
                    "127.0.0.1",
                    base + path,
                    "GET",
                    record.getFamily());
            record.setVendorId("self-hosted-image");
            record.setVendorName("Self-hosted image CAPTCHA");
            LinkedHashMap<String, String> f = new LinkedHashMap<>(fields);
            record.setFields(f);
            HttpMessage template =
                    new HttpMessage(
                            new HttpRequestHeader(
                                    "GET " + base + path + "?" + RequestMutator.encode(f) + " HTTP/1.1\r\nHost: 127.0.0.1"));
            record.setRequestTemplate(template);
        }
        record.getRequestTemplate().setUserObject(null);
        return record;
    }

    @Test
    void cookieCarrierIsMutatedAndPreservesOtherCookies() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        LinkedHashMap<String, String> fields = new LinkedHashMap<>();
        fields.put("username", "alice");
        FormControlRecord record = carrierRecord("/cookie", "POST", fields);
        record.setVendorId("behavioural-castle");
        record.setVendorName("Castle");
        record.setTokenField(null);
        record.setTokenCookie("aws-waf-token");
        record.getRequestTemplate()
                .getRequestHeader()
                .setHeader("Cookie", "other=1; aws-waf-token=GOODTOKEN; keep=2");
        HttpMessage genuine = record.getRequestTemplate().cloneAll();
        httpSend(genuine);
        assertEquals(200, genuine.getResponseHeader().getStatusCode());
        record.setHappyFingerprint(comparator.fingerprint(genuine));
        tokens.capture(record.getKey(), "GOODTOKEN", 1);

        TestRunResult result = run(record, tokens, comparator);

        TestOutcome absent = outcomeOf(result, TestType.TOKEN_ABSENT);
        assertNotNull(absent);
        assertEquals(Verdict.MATCHES_BLOCKED, absent.getVerdict());
        TestOutcome replay = outcomeOf(result, TestType.TOKEN_REPLAY);
        assertNotNull(replay);
        assertEquals(Verdict.MATCHES_HAPPY, replay.getVerdict());
        assertTrue(
                result.getFindings()
                        .contains(com.crimsonwall.crimsoncaptcha.alert.FindingType.TOKEN_REUSE_ACCEPTED),
                () -> dump(result));
    }

    @Test
    void headerCarrierIsMutated() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        LinkedHashMap<String, String> fields = new LinkedHashMap<>();
        fields.put("username", "alice");
        FormControlRecord record = formRecord("/header", fields);
        record.setVendorId("aws-waf");
        record.setVendorName("AWS WAF");
        record.setTokenField(null);
        record.setTokenHeader("x-aws-waf-token");
        record.getRequestTemplate().getRequestHeader().setHeader("x-aws-waf-token", "GOODTOKEN");
        HttpMessage genuine = record.getRequestTemplate().cloneAll();
        httpSend(genuine);
        record.setHappyFingerprint(comparator.fingerprint(genuine));
        tokens.capture(record.getKey(), "GOODTOKEN", 1);

        TestRunResult result = run(record, tokens, comparator);

        TestOutcome absent = outcomeOf(result, TestType.TOKEN_ABSENT);
        assertNotNull(absent);
        assertEquals(Verdict.MATCHES_BLOCKED, absent.getVerdict());
        TestOutcome garbage = outcomeOf(result, TestType.TOKEN_GARBAGE);
        assertNotNull(garbage);
        assertEquals(Verdict.MATCHES_BLOCKED, garbage.getVerdict());
    }

    @Test
    void nestedJsonTokenIsMutated() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        FormControlRecord record = formRecord("/json", new LinkedHashMap<>());
        record.setVendorId("recaptcha-v3");
        record.setVendorName("Google reCAPTCHA v3");
        record.setTokenField("data.recaptcha_token");
        record.setBodyType(FormControlRecord.BodyType.JSON);
        HttpMessage template =
                new HttpMessage(
                        new HttpRequestHeader(
                                "POST " + base + "/json HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json"));
        template.getRequestBody()
                .setBody("{\"user\":\"alice\",\"data\":{\"recaptcha_token\":\"GOODTOKEN\"}}");
        record.setRequestTemplate(template);
        HttpMessage genuine = template.cloneAll();
        httpSend(genuine);
        record.setHappyFingerprint(comparator.fingerprint(genuine));
        tokens.capture(record.getKey(), "GOODTOKEN", 1);

        TestRunResult result = run(record, tokens, comparator);

        TestOutcome absent = outcomeOf(result, TestType.TOKEN_ABSENT);
        assertNotNull(absent);
        assertEquals(Verdict.MATCHES_BLOCKED, absent.getVerdict());
        TestOutcome replay = outcomeOf(result, TestType.TOKEN_REPLAY);
        assertNotNull(replay);
        assertEquals(Verdict.MATCHES_HAPPY, replay.getVerdict());
    }

    @Test
    void getFormQueryTokenIsMutated() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        LinkedHashMap<String, String> fields = new LinkedHashMap<>();
        fields.put("username", "alice");
        fields.put("captcha", "GOODTOKEN");
        FormControlRecord record = carrierRecord("/getform", "GET", fields);
        record.setTokenField("captcha");
        HttpMessage genuine = record.getRequestTemplate().cloneAll();
        httpSend(genuine);
        record.setHappyFingerprint(comparator.fingerprint(genuine));
        tokens.capture(record.getKey(), "GOODTOKEN", 1);

        TestRunResult result = run(record, tokens, comparator);

        TestOutcome absent = outcomeOf(result, TestType.TOKEN_ABSENT);
        assertNotNull(absent);
        assertEquals(Verdict.MATCHES_BLOCKED, absent.getVerdict());
        TestOutcome replay = outcomeOf(result, TestType.TOKEN_REPLAY);
        assertNotNull(replay);
        assertEquals(Verdict.MATCHES_HAPPY, replay.getVerdict());
    }

    @Test
    void geetestV4QuadrupleIsMutatedAsFamily() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        LinkedHashMap<String, String> fields = new LinkedHashMap<>();
        fields.put("captcha_output", "GOOD1");
        fields.put("lot_number", "GOOD2");
        fields.put("pass_token", "GOOD3");
        fields.put("gen_time", "GOOD4");
        FormControlRecord record = formRecord("/geetest4", fields);
        record.setVendorId("geetest-v4");
        record.setVendorName("GeeTest v4");
        record.setTokenField("captcha_output");
        HttpMessage genuine = record.getRequestTemplate().cloneAll();
        httpSend(genuine);
        record.setHappyFingerprint(comparator.fingerprint(genuine));
        LinkedHashMap<String, String> tuple = new LinkedHashMap<>(fields);
        tokens.capture(record.getKey(), "GOOD1", tuple, 1);

        TestRunResult result = run(record, tokens, comparator);

        TestOutcome replay = outcomeOf(result, TestType.TOKEN_REPLAY);
        assertNotNull(replay);
        assertEquals(Verdict.MATCHES_HAPPY, replay.getVerdict());
        TestOutcome absent = outcomeOf(result, TestType.TOKEN_ABSENT);
        assertNotNull(absent);
        assertEquals(Verdict.MATCHES_BLOCKED, absent.getVerdict());
    }

    @Test
    void edgeChallengeIsInconclusiveAndStops() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        FormControlRecord record = formRecord("/challenge403", fields());

        TestRunResult result = run(record, tokens, comparator);

        assertTrue(result.getFindings().isEmpty(), () -> dump(result));
        TestOutcome absent = outcomeOf(result, TestType.TOKEN_ABSENT);
        assertNotNull(absent);
        assertEquals(Verdict.INCONCLUSIVE, absent.getVerdict());
        assertTrue(absent.getNote().contains("challenge"), absent.getNote());
        assertEquals(1, result.getRequestsSent(), () -> dump(result));
    }

    @Test
    void volumeCapLimitsProbeRequests() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        FormControlRecord record = formRecord("/enforced", fields());
        genuineSubmission(record, tokens, comparator);
        CaptchaConfig config = testConfig();
        config.setMaxRequestsPerAction(2);

        TestRunResult result =
                run(record, tokens, comparator, config, EnumSet.allOf(TestType.class), null);

        assertEquals(2, result.getRequestsSent(), () -> dump(result));
        assertTrue(result.isVolumeCapped());
    }

    @Test
    void stopOnRateLimitFalseKeepsProbingAndStaysInconclusive() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        FormControlRecord record = formRecord("/ratelimited", fields());
        CaptchaConfig config = testConfig();
        config.setStopOnRateLimit(false);

        TestRunResult result =
                run(record, tokens, comparator, config, EnumSet.allOf(TestType.class), null);

        assertTrue(result.getFindings().isEmpty(), () -> dump(result));
        assertTrue(result.getRequestsSent() > 1, () -> dump(result));
        TestOutcome absent = outcomeOf(result, TestType.TOKEN_ABSENT);
        assertNotNull(absent);
        assertEquals(Verdict.INCONCLUSIVE, absent.getVerdict());
    }

    @Test
    void cancellationStopsFurtherProbes() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        FormControlRecord record = formRecord("/enforced", fields());
        genuineSubmission(record, tokens, comparator);
        AtomicInteger sends = new AtomicInteger();
        AtomicBoolean cancelled = new AtomicBoolean(false);
        CaptchaTestEngine.RequestSender sender =
                msg -> {
                    httpSend(msg);
                    sends.incrementAndGet();
                    cancelled.set(true);
                };
        CaptchaTestEngine engine =
                new CaptchaTestEngine(
                        testConfig(),
                        DetectionCatalog.loadDefault(),
                        tokens,
                        sender,
                        comparator,
                        cancelled::get);

        TestRunResult result = engine.run(record, EnumSet.allOf(TestType.class));

        assertEquals(1, result.getRequestsSent(), () -> dump(result));
        assertTrue(result.getOutcomes().stream().anyMatch(o -> o.getSkipReason().contains("cancelled")), () -> dump(result));
    }

    @Test
    void multiUseEdgeTokenSkipsReplayStaleAndCrossContext() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        LinkedHashMap<String, String> fields = new LinkedHashMap<>();
        fields.put("username", "alice");
        FormControlRecord record = formRecord("/clientonly", fields);
        record.setVendorId("aws-waf");
        record.setVendorName("AWS WAF");
        record.setTokenField("aws-waf-token");
        record.setHappyFingerprint(comparator.fingerprint(responseMsg(200, "{\"ok\":true}")));
        tokens.capture(record.getKey(), "GOODTOKEN", 1);

        TestRunResult result = run(record, tokens, comparator);

        TestOutcome replay = outcomeOf(result, TestType.TOKEN_REPLAY);
        assertNotNull(replay);
        assertTrue(replay.isSkipped());
        assertTrue(replay.getSkipReason().contains("multi-use"), replay.getSkipReason());
        TestOutcome stale = outcomeOf(result, TestType.TOKEN_STALE);
        assertNotNull(stale);
        assertTrue(stale.isSkipped());
        TestOutcome cross = outcomeOf(result, TestType.TOKEN_CROSS_CONTEXT);
        assertNotNull(cross);
        assertTrue(cross.isSkipped());
    }

    private static HttpMessage responseMsg(int status, String body) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setResponseHeader(new HttpResponseHeader("HTTP/1.1 " + status + " X\r\n"));
        msg.getResponseBody().setBody(body);
        return msg;
    }

    @Test
    void authLossRedirectIsInconclusiveAndRaisesNoFinding() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        FormControlRecord record = formRecord("/authloss", fields());
        genuineSubmission(record, tokens, comparator);

        TestRunResult result = run(record, tokens, comparator);

        assertTrue(result.getFindings().isEmpty(), () -> dump(result));
        TestOutcome absent = outcomeOf(result, TestType.TOKEN_ABSENT);
        assertNotNull(absent);
        assertEquals(Verdict.INCONCLUSIVE, absent.getVerdict());
        assertTrue(absent.getNote().contains("session/auth"), absent.getNote());
    }

    @Test
    void corruptedTokenFamilyMemberReportsFamilyGap() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        LinkedHashMap<String, String> fields = new LinkedHashMap<>();
        fields.put("username", "alice");
        fields.put("geetest_challenge", "GOODCHAL");
        fields.put("geetest_validate", "GOODVAL");
        fields.put("geetest_seccode", "GOODSEC");
        FormControlRecord record = formRecord("/geetest-lax", fields);
        record.setVendorId("geetest");
        record.setVendorName("GeeTest v3");
        record.setTokenField("geetest_challenge");
        HttpMessage genuine = record.getRequestTemplate().cloneAll();
        httpSend(genuine);
        record.setHappyFingerprint(comparator.fingerprint(genuine));
        LinkedHashMap<String, String> tuple = new LinkedHashMap<>(fields);
        tuple.remove("username");
        tokens.capture(record.getKey(), "GOODCHAL", tuple, 1);

        TestRunResult result = run(record, tokens, comparator);

        assertTrue(
                result.getFindings()
                        .contains(com.crimsonwall.crimsoncaptcha.alert.FindingType.TOKEN_FAMILY_GAP),
                () -> dump(result));
        TestOutcome family = outcomeOf(result, TestType.TOKEN_FAMILY_CORRUPT);
        assertNotNull(family);
        assertEquals(Verdict.MATCHES_HAPPY, family.getVerdict());
        assertTrue(family.getLabel().contains("geetest_"), family.getLabel());
    }

    @Test
    void honeypotIsTestedOnTokenGuardedFormByReplayingCapturedToken() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        LinkedHashMap<String, String> fields = fields();
        fields.put("website", "");
        FormControlRecord record = formRecord("/captcha-honeypot", fields);
        record.setHoneypotFields(List.of("website"));
        genuineSubmission(record, tokens, comparator);

        TestRunResult result = run(record, tokens, comparator);

        assertTrue(
                result.getFindings()
                        .contains(com.crimsonwall.crimsoncaptcha.alert.FindingType.DECORATIVE_HONEYPOT),
                () -> dump(result));
        TestOutcome honey = outcomeOf(result, TestType.HONEYPOT_FILLED);
        assertNotNull(honey);
        assertEquals(Verdict.MATCHES_HAPPY, honey.getVerdict());
    }

    @Test
    void turnstileReplayWithinConvergenceWindowIsSkipped() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        FormControlRecord record = formRecord("/reusable", fields());
        record.setVendorId("turnstile");
        record.setVendorName("Cloudflare Turnstile");
        record.setTokenField(TOKEN_FIELD);
        genuineSubmission(record, tokens, comparator);

        TestRunResult result = run(record, tokens, comparator);

        TestOutcome replay = outcomeOf(result, TestType.TOKEN_REPLAY);
        assertNotNull(replay);
        assertTrue(replay.isSkipped());
        assertTrue(replay.getSkipReason().contains("Turnstile"), replay.getSkipReason());
        assertFalse(result.getFindings().contains(
                com.crimsonwall.crimsoncaptcha.alert.FindingType.TOKEN_REUSE_ACCEPTED));
    }

    @Test
    void previousSessionTokenAcceptedReportsCrossSessionFinding() throws Exception {
        TokenStore tokens = new TokenStore(3);
        ResponseComparator comparator = new ResponseComparator(List.of());
        FormControlRecord record = formRecord("/reusable", fields());
        genuineSubmission(record, tokens, comparator);
        // Move the captured token into the previous-session pool.
        tokens.archiveCurrentSession();

        TestRunResult result = run(record, tokens, comparator);

        assertTrue(
                result.getFindings()
                        .contains(com.crimsonwall.crimsoncaptcha.alert.FindingType.CROSS_SESSION_TOKEN_ACCEPTED),
                () -> dump(result));
        TestOutcome crossSession = outcomeOf(result, TestType.TOKEN_CROSS_SESSION);
        assertNotNull(crossSession);
        assertEquals(Verdict.MATCHES_HAPPY, crossSession.getVerdict());
    }

    /** username + token: no CSRF-shaped field, so no refresh fetch is triggered. */
    private static LinkedHashMap<String, String> fields() {
        LinkedHashMap<String, String> fields = new LinkedHashMap<>();
        fields.put("username", "alice");
        fields.put(TOKEN_FIELD, GOOD_TOKEN);
        return fields;
    }

    /** username + stale CSRF token + token, for the refresh scenario. */
    private static LinkedHashMap<String, String> fieldsWithStaleCsrf() {
        LinkedHashMap<String, String> fields = fields();
        fields.put("csrf_token", "csrfSTALE");
        return fields;
    }
}
