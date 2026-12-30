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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsoncaptcha.ExtensionCrimsonCaptcha;
import java.util.Set;
import java.util.stream.Collectors;
import net.sf.json.JSONObject;
import org.junit.jupiter.api.Test;
import org.zaproxy.zap.extension.api.ApiAction;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.api.ApiView;

class CrimsonCaptchaAPITest {

    @Test
    void exposesExpectedPrefixActionsAndViews() {
        CrimsonCaptchaAPI api = new CrimsonCaptchaAPI(new ExtensionCrimsonCaptcha());
        assertEquals("crimsoncaptcha", api.getPrefix());
        Set<String> actions =
                api.getApiActions().stream().map(ApiAction::getName).collect(Collectors.toSet());
        assertTrue(actions.contains(CrimsonCaptchaAPI.ACTION_TEST));
        assertTrue(actions.contains(CrimsonCaptchaAPI.ACTION_TEST_HOST));
        assertTrue(actions.contains(CrimsonCaptchaAPI.ACTION_TEST_IN_SCOPE));
        assertTrue(actions.contains(CrimsonCaptchaAPI.ACTION_CANCEL));
        assertTrue(actions.contains(CrimsonCaptchaAPI.ACTION_SET_BASELINE));
        assertTrue(actions.contains(CrimsonCaptchaAPI.ACTION_SET_TRIAGE));
        assertTrue(actions.contains(CrimsonCaptchaAPI.ACTION_IMPORT_STATE));
        Set<String> views =
                api.getApiViews().stream().map(ApiView::getName).collect(Collectors.toSet());
        assertTrue(views.contains(CrimsonCaptchaAPI.VIEW_CATALOG));
        assertTrue(views.contains(CrimsonCaptchaAPI.VIEW_OUTCOMES));
        assertTrue(views.contains(CrimsonCaptchaAPI.VIEW_STATUS));
        assertTrue(views.contains(CrimsonCaptchaAPI.VIEW_CONFIG));
        assertTrue(views.contains(CrimsonCaptchaAPI.VIEW_EXPORT));
        assertTrue(views.contains(CrimsonCaptchaAPI.VIEW_EXPORT_STATE));
    }

    @Test
    void configViewReturnsCurrentSettings() throws Exception {
        CrimsonCaptchaAPI api = new CrimsonCaptchaAPI(new ExtensionCrimsonCaptcha());
        ApiResponse response = api.handleApiView(CrimsonCaptchaAPI.VIEW_CONFIG, new JSONObject());
        assertNotNull(response);
        assertNotNull(response.toJSON());
    }
}
