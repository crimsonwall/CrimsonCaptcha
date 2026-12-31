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
package com.crimsonwall.crimsoncaptcha.ui;

import com.crimsonwall.crimsoncaptcha.ExtensionCrimsonCaptcha;
import com.crimsonwall.crimsoncaptcha.test.RequestMutator;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpHeaderField;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.view.popup.PopupMenuItemHistoryReferenceContainer;

/**
 * Context-menu item that explicitly marks the selected message/response as the happy baseline
 * for its guarded action, so testers do not have to rely only on the automatic success heuristic.
 */
public class PopupMenuSetBaseline extends PopupMenuItemHistoryReferenceContainer {

    private static final long serialVersionUID = 1L;

    private static final Logger LOGGER = LogManager.getLogger(PopupMenuSetBaseline.class);

    private final transient ExtensionCrimsonCaptcha extension;

    public PopupMenuSetBaseline(ExtensionCrimsonCaptcha extension) {
        super(Constant.messages.getString("crimsoncaptcha.popup.baseline"));
        this.extension = extension;
    }

    @Override
    protected void performAction(HistoryReference href) {
        try {
            HttpMessage msg = href.getHttpMessage();
            if (msg == null) {
                return;
            }
            if (extension.setHappyBaseline(msg) != null) {
                extension.showPanel();
            }
        } catch (Exception e) {
            LOGGER.warn("Could not set Crimson Captcha happy baseline from history menu", e);
        }
    }

    @Override
    protected boolean isButtonEnabledForHistoryReference(HistoryReference href) {
        if (href == null) {
            return false;
        }
        try {
            HttpMessage msg = href.getHttpMessage();
            if (msg == null
                    || msg.getRequestHeader() == null
                    || msg.getResponseHeader() == null
                    || msg.getResponseHeader().isEmpty()) {
                return false;
            }
            if (extension.getControlStore().findByMessage(msg) != null) {
                return true;
            }
            for (String name : RequestMutator.fieldNames(msg)) {
                if (extension.getFingerprinter().tokenFieldOwner(name) != null) {
                    return true;
                }
            }
            for (HttpHeaderField header : msg.getRequestHeader().getHeaders()) {
                if (extension.getFingerprinter().tokenHeaderOwner(header.getName()) != null) {
                    return true;
                }
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public boolean isSafe() {
        // No requests are sent; only local state is updated.
        return true;
    }
}
