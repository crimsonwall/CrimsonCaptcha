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
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.test.RequestMutator;
import java.util.List;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpHeaderField;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.view.popup.PopupMenuItemHistoryReferenceContainer;

/**
 * Context-menu item that runs the enforcement tests against the guarded action behind the
 * selected History/Sites message.
 */
public class PopupMenuTestForm extends PopupMenuItemHistoryReferenceContainer {

    private static final long serialVersionUID = 1L;

    private static final Logger LOGGER = LogManager.getLogger(PopupMenuTestForm.class);

    private final transient ExtensionCrimsonCaptcha extension;

    public PopupMenuTestForm(ExtensionCrimsonCaptcha extension) {
        super(Constant.messages.getString("crimsoncaptcha.popup.test"));
        this.extension = extension;
    }

    @Override
    protected void performAction(HistoryReference href) {
        try {
            HttpMessage msg = href.getHttpMessage();
            if (msg == null) {
                return;
            }
            FormControlRecord record = extension.getControlStore().findByMessage(msg);
            if (record == null) {
                // Not catalogued yet — build a record when the message itself carries a token field.
                record = extension.adHocRecord(msg);
            }
            if (record == null) {
                // Right-clicked the form page rather than the submission: match the record
                // catalogued from this page's history entry.
                record = extension.getControlStore().all().stream()
                        .filter(r -> r.getSourceHistoryId() == href.getHistoryId())
                        .findFirst()
                        .orElse(null);
            }
            if (record != null) {
                extension.getPanel().selectRecord(record.getKey());
                extension.showPanel();
                extension.getPanel().runTests(List.of(record));
            }
        } catch (Exception e) {
            // Message no longer available or the panel could not be opened.
            LOGGER.warn("Could not start Crimson Captcha test from history menu", e);
        }
    }

    @Override
    protected boolean isButtonEnabledForHistoryReference(HistoryReference href) {
        if (href == null) {
            return false;
        }
        try {
            HttpMessage msg = href.getHttpMessage();
            if (msg == null || msg.getRequestHeader() == null) {
                return false;
            }
            if (extension.getControlStore().findByMessage(msg) != null) {
                return true;
            }
            // Side-effect-free check of the ad-hoc path: a recognised token field in the request.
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
            // Or: the message is the form page a record was catalogued from.
            return extension.getControlStore().all().stream()
                    .anyMatch(r -> r.getSourceHistoryId() == href.getHistoryId());
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public boolean isSafe() {
        // The action sends test requests to the target.
        return false;
    }
}
