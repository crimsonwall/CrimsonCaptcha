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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsoncaptcha.catalog.ControlFamily;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.catalog.TriageStatus;
import com.crimsonwall.crimsoncaptcha.token.CapturedToken;
import com.crimsonwall.crimsoncaptcha.token.TokenStore;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;

/** Checks that cleanup keeps tester data and that the state file holds no credentials. */
class SessionStateSafetyTest {

    private static final String ACTION = "https://auth.crimsonwall.com/login";

    private static FormControlRecord record() {
        FormControlRecord record =
                new FormControlRecord(
                        "POST|" + ACTION,
                        "auth.crimsonwall.com",
                        ACTION,
                        "POST",
                        ControlFamily.VENDOR_CHALLENGE);
        record.setTokenField("g-recaptcha-response");
        return record;
    }

    private static HttpMessage template(String header, String body) throws Exception {
        HttpMessage msg =
                new HttpMessage(
                        new HttpRequestHeader(
                                "POST " + ACTION + " HTTP/1.1\r\n"
                                        + "Content-Type: application/x-www-form-urlencoded"
                                        + header));
        msg.getRequestBody().setBody(body);
        return msg;
    }

    @Test
    void oldFilesKeepTesterData(@TempDir Path dir) throws Exception {
        FormControlRecord record = record();
        record.setTriageStatus(TriageStatus.CONFIRMED);
        record.setTriageNote("CW-note");
        TokenStore tokens = new TokenStore(3);
        tokens.restore(
                new CapturedToken(
                        "CW-token-value", record.getKey(), 1L, 0, new LinkedHashMap<>()));
        Path old = dir.resolve("session-1.json");
        SessionStateStore.save(old, List.of(record), tokens, Map.of());
        Files.setLastModifiedTime(old, FileTime.fromMillis(1000L));
        Files.writeString(dir.resolve("session-2.json"), "{\"version\":1}");

        SessionStateStore.pruneOldSessions(dir, 1);

        SessionStateStore.Snapshot snapshot = SessionStateStore.load(old);
        assertEquals("CW-note", snapshot.records.get(0).getTriageNote());
        assertTrue(snapshot.tokens.isEmpty());
        assertEquals(1000L, Files.getLastModifiedTime(old).toMillis());
    }

    @Test
    void anEmptyStateMakesNoFileButUpdatesAnOldOne(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("session-3.json");
        SessionStateStore.save(file, List.of(), new TokenStore(3), Map.of());
        assertFalse(Files.exists(file));
        SessionStateStore.save(file, List.of(record()), new TokenStore(3), Map.of());
        SessionStateStore.save(file, List.of(), new TokenStore(3), Map.of());
        assertTrue(SessionStateStore.load(file).records.isEmpty());
    }

    @Test
    void headerAndBodySecretsAreNotSaved(@TempDir Path dir) throws Exception {
        String[][] samples = {
            {"\r\nX-Auth-Token: CW-secret-1", "user=crimson"},
            {"\r\nX-Session-Token: CW-secret-1", "user=crimson"},
            {"\r\nX-CSRF-Token: CW-secret-1", "user=crimson"},
            {"", "otp=CW-secret-1"},
            {"", "session_id=CW-secret-1"}
        };
        for (String[] sample : samples) {
            FormControlRecord record = record();
            record.setRequestTemplate(template(sample[0], sample[1]));
            record.setFields(
                    com.crimsonwall.crimsoncaptcha.test.RequestMutator.parseQuery(sample[1]));
            Path file = dir.resolve("session-4.json");
            SessionStateStore.save(file, List.of(record), new TokenStore(3), Map.of());
            assertFalse(Files.readString(file).contains("CW-secret-1"), sample[0] + sample[1]);
            assertTrue(SessionStateStore.load(file).records.get(0).isNeedsCapture());
        }
    }

    @Test
    void aCaptchaTokenDoesNotDropTheTemplate(@TempDir Path dir) throws Exception {
        FormControlRecord record = record();
        record.setRequestTemplate(
                template("", "user=crimson&g-recaptcha-response=CW-tok&fc-token=CW-fc"));
        Path file = dir.resolve("session-5.json");
        SessionStateStore.save(file, List.of(record), new TokenStore(3), Map.of());
        assertFalse(SessionStateStore.load(file).records.get(0).isNeedsCapture());
    }

    @Test
    void usualWordsAndVendorTokensDoNotDropTheTemplate(@TempDir Path dir) throws Exception {
        String[][] samples = {
            {"recaptcha-v2", "author=crimson&passengers=2"},
            {"geetest-v4", "user=crimson&pass_token=CW-gt&lot_number=CW-lot"}
        };
        for (String[] sample : samples) {
            FormControlRecord record = record();
            record.setVendorId(sample[0]);
            record.setRequestTemplate(template("", sample[1]));
            record.setFields(
                    com.crimsonwall.crimsoncaptcha.test.RequestMutator.parseQuery(sample[1]));
            Path file = dir.resolve("session-6.json");
            SessionStateStore.save(file, List.of(record), new TokenStore(3), Map.of());
            assertFalse(SessionStateStore.load(file).records.get(0).isNeedsCapture(), sample[1]);
        }
    }

    @Test
    void longerCredentialNamesStillDropTheTemplate(@TempDir Path dir) throws Exception {
        for (String body :
                new String[] {
                    "userpassword=CW-secret-1",
                    "authorization=CW-secret-1",
                    "passenger_password=CW-secret-1",
                    "oauthtoken=CW-secret-1"
                }) {
            FormControlRecord record = record();
            record.setRequestTemplate(template("", body));
            record.setFields(com.crimsonwall.crimsoncaptcha.test.RequestMutator.parseQuery(body));
            Path file = dir.resolve("session-7.json");
            SessionStateStore.save(file, List.of(record), new TokenStore(3), Map.of());
            assertFalse(Files.readString(file).contains("CW-secret-1"), body);
        }
    }

    @Test
    void theCurrentFileKeepsItsTokens(@TempDir Path dir) throws Exception {
        FormControlRecord record = record();
        TokenStore tokens = new TokenStore(3);
        tokens.restore(
                new CapturedToken(
                        "CW-token-value", record.getKey(), 1L, 0, new LinkedHashMap<>()));
        Path current = dir.resolve("session-1.json");
        SessionStateStore.save(current, List.of(record), tokens, Map.of());
        Files.setLastModifiedTime(current, FileTime.fromMillis(1000L));
        Files.writeString(dir.resolve("session-2.json"), "{\"version\":1}");

        SessionStateStore.pruneOldSessions(dir, 1, current);

        assertFalse(SessionStateStore.load(current).tokens.isEmpty());
    }
}
