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
package com.crimsonwall.crimsoncaptcha.scan;

import com.crimsonwall.crimsoncaptcha.ExtensionCrimsonCaptcha;
import com.crimsonwall.crimsoncaptcha.alert.FindingType;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.test.CaptchaTestEngine;
import com.crimsonwall.crimsoncaptcha.test.ResponseComparator;
import com.crimsonwall.crimsoncaptcha.test.TestRunResult;
import com.crimsonwall.crimsoncaptcha.test.TestType;
import java.util.EnumSet;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.AbstractAppPlugin;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.core.scanner.Plugin;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Active-scan rule that runs the enforcement-verification engine against guarded actions in the
 * scanned tree. Variant count scales with the configured attack strength so the rule stays
 * volume-capped by construction; it never solves or evades a challenge.
 */
public class CaptchaEnforcementScanRule extends AbstractAppPlugin {

    private static final int PLUGIN_ID = FindingType.ACTIVE_PLUGIN_ID;

    private volatile ExtensionCrimsonCaptcha extension;

    /** Instantiated by ZAP through the add-on manifest; the extension is resolved lazily. */
    public CaptchaEnforcementScanRule() {}

    private ExtensionCrimsonCaptcha extension() {
        ExtensionCrimsonCaptcha ext = extension;
        if (ext == null) {
            ext =
                    (ExtensionCrimsonCaptcha)
                            Control.getSingleton()
                                    .getExtensionLoader()
                                    .getExtension(ExtensionCrimsonCaptcha.NAME);
            if (ext != null) {
                extension = ext;
            }
        }
        return ext;
    }

    @Override
    public int getId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return Constant.messages.getString("crimsoncaptcha.ascan.name");
    }

    @Override
    public String getDescription() {
        return Constant.messages.getString("crimsoncaptcha.ascan.desc");
    }

    @Override
    public String getSolution() {
        return Constant.messages.getString("crimsoncaptcha.ascan.sol");
    }

    @Override
    public String getReference() {
        return "https://github.com/crimsonwall/crimsoncaptcha";
    }

    @Override
    public int getCategory() {
        return Category.MISC;
    }

    @Override
    public void scan() {
        HttpMessage msg = getBaseMsg();
        ExtensionCrimsonCaptcha ext = extension();
        if (ext == null || msg == null) {
            return;
        }
        FormControlRecord record = ext.getControlStore().findByMessage(msg);
        if (record == null) {
            record = ext.adHocRecordAutomatic(msg);
        }
        if (record == null || record.isReportOnly()) {
            return;
        }

        CaptchaTestEngine engine =
                new CaptchaTestEngine(
                        ext.getCaptchaConfig(),
                        ext.getCatalog(),
                        ext.getTokenStore(),
                        this::send,
                        new ResponseComparator(
                                ext.getCaptchaConfig().compiledStripPatterns()),
                        () -> isStop() || Thread.currentThread().isInterrupted());
        TestRunResult result = engine.run(record, selectedByStrength());
        for (FindingType finding : result.getFindings()) {
            raiseFinding(finding, record, result);
        }
    }

    void send(HttpMessage msg) throws java.io.IOException {
        // The baseline does not follow redirects, so the probes must not follow them.
        sendAndReceive(msg, false);
    }

    private EnumSet<TestType> selectedByStrength() {
        EnumSet<TestType> selected = EnumSet.of(TestType.TOKEN_ABSENT, TestType.TOKEN_GARBAGE);
        Plugin.AttackStrength strength = getAttackStrength();
        if (strength != Plugin.AttackStrength.LOW) {
            selected.add(TestType.TOKEN_EMPTY);
            selected.add(TestType.BRANCH_KNOWN);
            selected.add(TestType.BRANCH_RANDOM);
            selected.add(TestType.VERB_ALTERNATE);
        }
        if (strength == Plugin.AttackStrength.HIGH || strength == Plugin.AttackStrength.INSANE) {
            selected.add(TestType.TOKEN_REPLAY);
            selected.add(TestType.TOKEN_CROSS_CONTEXT);
            selected.add(TestType.TOKEN_STALE);
            selected.add(TestType.HONEYPOT_FILLED);
            selected.add(TestType.TIME_TRAP);
        }
        return selected;
    }

    private void raiseFinding(FindingType type, FormControlRecord record, TestRunResult result) {
        String prefix = "crimsoncaptcha.finding." + type.keySuffix();
        AlertBuilder alert = newAlert();
        HttpMessage probe = result.getProbe(type);
        if (probe != null) {
            alert.setMessage(probe);
        }
        alert.setAlertRef(type.alertRef())
                .setName(Constant.messages.getString(prefix + ".name"))
                .setRisk(type.getDefaultRisk())
                .setConfidence(type.getDefaultConfidence())
                .setCweId(693)
                .setDescription(
                        Constant.messages.getString(prefix + ".desc")
                                + " Guarded action: "
                                + record.getMethod()
                                + " "
                                + record.getActionUrl()
                                + " ("
                                + record.getVendorName()
                                + "). Requests sent: "
                                + result.getRequestsSent())
                .setSolution(Constant.messages.getString(prefix + ".sol"))
                .setReference("https://github.com/crimsonwall/crimsoncaptcha")
                .setEvidence(record.getEvidence())
                .raise();
    }
}
