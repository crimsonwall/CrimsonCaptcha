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
package com.crimsonwall.crimsoncaptcha.af;

import com.crimsonwall.crimsoncaptcha.ExtensionCrimsonCaptcha;
import java.util.List;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.Extension;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.zaproxy.addon.automation.ExtensionAutomation;

/**
 * Registers the CrimsonCaptcha Automation Framework job. Loaded only when the automation add-on
 * is installed; CrimsonCaptcha itself has no mandatory automation dependency.
 */
public class ExtensionCrimsonCaptchaAutomation extends ExtensionAdaptor {

    private static final Logger LOGGER =
            LogManager.getLogger(ExtensionCrimsonCaptchaAutomation.class);

    public static final String NAME = "ExtensionCrimsonCaptchaAutomation";

    private CrimsonCaptchaAutomationJob job;

    public ExtensionCrimsonCaptchaAutomation() {
        super(NAME);
    }

    @Override
    public List<Class<? extends Extension>> getDependencies() {
        return List.of(ExtensionAutomation.class, ExtensionCrimsonCaptcha.class);
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void postInit() {
        super.postInit();
        ExtensionAutomation automation =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionAutomation.class);
        ExtensionCrimsonCaptcha main =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionCrimsonCaptcha.class);
        if (automation == null || main == null) {
            LOGGER.warn("Crimson Captcha automation job is not registered: a needed extension is missing");
            return;
        }
        job = new CrimsonCaptchaAutomationJob(main);
        automation.registerAutomationJob(job);
    }

    @Override
    public void unload() {
        ExtensionAutomation automation =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionAutomation.class);
        if (automation != null && job != null) {
            automation.unregisterAutomationJob(job);
        }
        job = null;
        super.unload();
    }

    @Override
    public String getDescription() {
        return "Automation Framework job for Crimson Captcha.";
    }
}
