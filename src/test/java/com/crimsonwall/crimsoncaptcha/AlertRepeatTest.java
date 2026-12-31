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
package com.crimsonwall.crimsoncaptcha;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.crimsonwall.crimsoncaptcha.scan.CrimsonCaptchaPassiveScanner;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import net.htmlparser.jericho.Source;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.extension.ExtensionLoader;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.zaproxy.zap.ZAP;
import org.zaproxy.zap.eventBus.Event;
import org.zaproxy.zap.extension.alert.AlertEventPublisher;
import org.zaproxy.zap.extension.pscan.PassiveScanActions;
import org.zaproxy.zap.extension.pscan.PassiveScanData;
import org.zaproxy.zap.utils.I18N;

/** Checks that a deleted alert can be raised again. */
class AlertRepeatTest {

    private static final String PAGE = "https://auth.crimsonwall.com/register";

    // The public reCAPTCHA v2 test key of the vendor.
    private static final String TEST_KEY = "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI";

    private final ExtensionCrimsonCaptcha ext = new ExtensionCrimsonCaptcha();
    private final List<Alert> alerts = new ArrayList<>();

    @BeforeEach
    void setUp() {
        Constant.messages = new I18N(Locale.ENGLISH);
        ExtensionLoader loader = new ExtensionLoader(Model.getSingleton(), null);
        Control.initSingletonForTesting(Model.getSingleton(), loader);
        loader.addExtension(ext);
        ext.hook(new ExtensionHook(Model.getSingleton(), null));
    }

    @AfterEach
    void tearDown() {
        ext.unload();
    }

    private void browse() throws Exception {
        HttpMessage msg =
                new HttpMessage(new HttpRequestHeader("GET " + PAGE + " HTTP/1.1"));
        msg.setResponseHeader(
                new HttpResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"));
        msg.getResponseBody()
                .setBody(
                        "<form method=post action=/register>"
                                + "<script src=\"https://www.google.com/recaptcha/api.js\"></script>"
                                + "<div class=g-recaptcha data-sitekey=\""
                                + TEST_KEY
                                + "\"></div></form>");
        CrimsonCaptchaPassiveScanner scanner = new CrimsonCaptchaPassiveScanner();
        scanner.setHelper(new PassiveScanData(msg));
        scanner.setPassiveScanActions(
                new PassiveScanActions() {
                    @Override
                    public void addHistoryTag(HistoryReference ref, String tag) {}

                    @Override
                    public void raiseAlert(HistoryReference ref, Alert alert) {
                        alerts.add(alert);
                    }
                });
        scanner.scanHttpResponseReceive(msg, 1, new Source(msg.getResponseBody().toString()));
    }

    private static void publish(String type, Map<String, String> params) {
        ZAP.getEventBus()
                .publishSyncEvent(
                        AlertEventPublisher.getPublisher(),
                        new Event(AlertEventPublisher.getPublisher(), type, null, params));
    }

    private long testKeyAlerts() {
        return alerts.stream().filter(a -> a.getPluginId() == 60300 && a.getAlertRef().contains("test-key")).count();
    }

    @Test
    void deletionOfAllAlertsAllowsTheTestKeyAlertAgain() throws Exception {
        browse();
        browse();
        assertEquals(1, testKeyAlerts());

        publish(AlertEventPublisher.ALL_ALERTS_REMOVED_EVENT, Map.of());
        browse();

        assertEquals(2, testKeyAlerts());
    }

    @Test
    void deletionOfOneAlertAllowsOnlyThatAlertAgain() throws Exception {
        browse();
        // An alert of another page does not change the state.
        publish(
                AlertEventPublisher.ALERT_REMOVED_EVENT,
                Map.of("pluginId", "60300", "uri", "https://crimsonwall.com/other"));
        browse();
        assertEquals(1, testKeyAlerts());

        publish(
                AlertEventPublisher.ALERT_REMOVED_EVENT,
                Map.of("pluginId", "60300", "uri", PAGE));
        browse();

        assertEquals(2, testKeyAlerts());
    }

    @Test
    void aNewSessionAllowsTheTestKeyAlertAgain() throws Exception {
        ext.switchSession(201L);
        browse();
        ext.switchSession(202L);
        browse();

        assertEquals(2, testKeyAlerts());
    }
}
