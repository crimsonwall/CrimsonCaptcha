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
import com.crimsonwall.crimsoncaptcha.config.CaptchaConfig;
import java.awt.BorderLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.File;
import java.util.ArrayList;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.view.AbstractParamPanel;

/** Options panel under Tools → Options → CrimsonCaptcha. */
public final class OptionsCaptchaPanel extends AbstractParamPanel {

    private static final long serialVersionUID = 1L;

    private final transient ExtensionCrimsonCaptcha extension;

    private JCheckBox passiveEnabled;
    private JCheckBox scopeOnly;
    private JCheckBox testAbsent;
    private JCheckBox testEmpty;
    private JCheckBox testGarbage;
    private JCheckBox testReplay;
    private JCheckBox testCrossContext;
    private JCheckBox testStale;
    private JCheckBox testBranch;
    private JCheckBox testHoneypot;
    private JCheckBox testVerb;
    private JCheckBox testFamilyCorrupt;
    private JCheckBox testCrossSession;
    private JCheckBox testDoubleUse;
    private JCheckBox stopOnRateLimit;
    private JCheckBox requireScopeRuns;
    private JSpinner maxRequestsSpinner;
    private JSpinner paceSpinner;
    private JSpinner staleThresholdSpinner;
    private JSpinner maxTokensSpinner;
    private JSpinner maxRunSpinner;
    private JSpinner maxHostSpinner;
    private JSpinner cooldownSpinner;
    private JTextField identityRegexField;
    private JTextField detectionsPathField;
    private JTextArea stripRegexArea;

    public OptionsCaptchaPanel(ExtensionCrimsonCaptcha extension) {
        this.extension = extension;
        setName(Constant.messages.getString("crimsoncaptcha.options.title"));
        setLayout(new BorderLayout());

        JPanel content = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 6, 4, 6);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1.0;
        gbc.gridx = 0;
        gbc.gridy = 0;

        content.add(buildPassiveSection(), gbc);
        gbc.gridy++;
        content.add(buildTestsSection(), gbc);
        gbc.gridy++;
        content.add(buildSafetySection(), gbc);
        gbc.gridy++;
        content.add(buildNormalisationSection(), gbc);
        gbc.gridy++;
        content.add(buildCatalogSection(), gbc);
        gbc.gridy++;
        gbc.fill = GridBagConstraints.NONE;
        gbc.anchor = GridBagConstraints.EAST;
        JButton resetButton = new JButton(Constant.messages.getString("crimsoncaptcha.options.reset"));
        resetButton.addActionListener(e -> resetToDefaults());
        content.add(resetButton, gbc);

        add(new JScrollPane(content), BorderLayout.CENTER);
    }

    private JPanel section(String titleKey) {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(
                BorderFactory.createTitledBorder(Constant.messages.getString(titleKey)));
        return panel;
    }

    private GridBagConstraints row(int y) {
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(2, 6, 2, 6);
        c.anchor = GridBagConstraints.WEST;
        c.fill = GridBagConstraints.HORIZONTAL;
        c.gridy = y;
        return c;
    }

    private JCheckBox checkBox(String key) {
        JCheckBox box = new JCheckBox(Constant.messages.getString(key));
        box.setToolTipText(Constant.messages.getString(key + ".tooltip"));
        return box;
    }

    private JPanel buildPassiveSection() {
        JPanel panel = section("crimsoncaptcha.options.group.passive");
        passiveEnabled = checkBox("crimsoncaptcha.options.passive.enable");
        scopeOnly = checkBox("crimsoncaptcha.options.scopeonly");
        GridBagConstraints c = row(0);
        c.gridx = 0;
        c.gridwidth = 2;
        panel.add(passiveEnabled, c);
        c = row(1);
        c.gridx = 0;
        c.gridwidth = 2;
        panel.add(scopeOnly, c);
        return panel;
    }

    private JPanel buildTestsSection() {
        JPanel panel = section("crimsoncaptcha.options.group.tests");
        testAbsent = checkBox("crimsoncaptcha.options.tests.absent");
        testEmpty = checkBox("crimsoncaptcha.options.tests.empty");
        testGarbage = checkBox("crimsoncaptcha.options.tests.garbage");
        testReplay = checkBox("crimsoncaptcha.options.tests.replay");
        testCrossContext = checkBox("crimsoncaptcha.options.tests.crosscontext");
        testStale = checkBox("crimsoncaptcha.options.tests.stale");
        testBranch = checkBox("crimsoncaptcha.options.tests.branch");
        testHoneypot = checkBox("crimsoncaptcha.options.tests.honeypot");
        testVerb = checkBox("crimsoncaptcha.options.tests.verb");
        testFamilyCorrupt = checkBox("crimsoncaptcha.options.tests.family");
        testCrossSession = checkBox("crimsoncaptcha.options.tests.crosssession");
        testDoubleUse = checkBox("crimsoncaptcha.options.tests.doubleuse");

        JCheckBox[] boxes = {
            testAbsent, testEmpty, testGarbage, testReplay, testCrossContext,
            testStale, testBranch, testHoneypot, testVerb, testFamilyCorrupt, testCrossSession,
            testDoubleUse
        };
        for (int i = 0; i < boxes.length; i++) {
            // One column. Two columns are wider than the options window.
            GridBagConstraints c = row(i);
            c.gridx = 0;
            c.weightx = 1.0;
            panel.add(boxes[i], c);
        }
        return panel;
    }

    private JPanel buildSafetySection() {
        JPanel panel = section("crimsoncaptcha.options.group.safety");
        maxRequestsSpinner =
                new JSpinner(
                        new SpinnerNumberModel(
                                CaptchaConfig.DEFAULT_MAX_REQUESTS,
                                1,
                                CaptchaConfig.MAX_ALLOWED_REQUESTS,
                                1));
        paceSpinner =
                new JSpinner(
                        new SpinnerNumberModel(
                                CaptchaConfig.DEFAULT_PACE_MILLIS,
                                0,
                                CaptchaConfig.MAX_PACE_MILLIS,
                                50));
        staleThresholdSpinner =
                new JSpinner(new SpinnerNumberModel(CaptchaConfig.DEFAULT_STALE_SECONDS, 10, 86400, 10));
        maxTokensSpinner =
                new JSpinner(
                        new SpinnerNumberModel(
                                CaptchaConfig.DEFAULT_MAX_TOKENS_PER_FORM, 1, 10, 1));
        maxRunSpinner =
                new JSpinner(
                        new SpinnerNumberModel(
                                CaptchaConfig.DEFAULT_MAX_REQUESTS_PER_RUN, 1, 10000, 10));
        maxHostSpinner =
                new JSpinner(
                        new SpinnerNumberModel(
                                CaptchaConfig.DEFAULT_MAX_REQUESTS_PER_HOST, 1, 5000, 5));
        cooldownSpinner =
                new JSpinner(
                        new SpinnerNumberModel(
                                CaptchaConfig.DEFAULT_HOST_COOLDOWN_MILLIS, 0, 60000, 500));
        stopOnRateLimit = checkBox("crimsoncaptcha.options.stoponratelimit");
        requireScopeRuns = checkBox("crimsoncaptcha.options.requirescope");

        addLabeled(panel, 0, "crimsoncaptcha.options.maxrequests", maxRequestsSpinner);
        addLabeled(panel, 1, "crimsoncaptcha.options.maxrun", maxRunSpinner);
        addLabeled(panel, 2, "crimsoncaptcha.options.maxhost", maxHostSpinner);
        addLabeled(panel, 3, "crimsoncaptcha.options.cooldown", cooldownSpinner);
        addLabeled(panel, 4, "crimsoncaptcha.options.pace", paceSpinner);
        addLabeled(panel, 5, "crimsoncaptcha.options.stale", staleThresholdSpinner);
        addLabeled(panel, 6, "crimsoncaptcha.options.maxtokens", maxTokensSpinner);
        GridBagConstraints c = row(7);
        c.gridx = 0;
        c.gridwidth = 2;
        panel.add(stopOnRateLimit, c);
        c = row(8);
        c.gridx = 0;
        c.gridwidth = 2;
        panel.add(requireScopeRuns, c);
        return panel;
    }

    private void addLabeled(JPanel panel, int y, String labelKey, javax.swing.JComponent field) {
        GridBagConstraints c = row(y);
        c.gridx = 0;
        c.weightx = 0.0;
        panel.add(new JLabel(Constant.messages.getString(labelKey)), c);
        c = row(y);
        c.gridx = 1;
        c.weightx = 0.0;
        c.fill = GridBagConstraints.NONE;
        panel.add(field, c);
    }

    private JPanel buildNormalisationSection() {
        JPanel panel = section("crimsoncaptcha.options.group.normalise");
        GridBagConstraints c = row(0);
        c.gridx = 0;
        c.gridwidth = 1;
        c.weightx = 0.0;
        panel.add(
                new JLabel(Constant.messages.getString("crimsoncaptcha.options.identityregex")), c);
        c = row(0);
        c.gridx = 1;
        c.weightx = 1.0;
        identityRegexField = new JTextField(20);
        identityRegexField.setToolTipText(
                Constant.messages.getString("crimsoncaptcha.options.identityregex.tooltip"));
        panel.add(identityRegexField, c);

        c = row(1);
        c.gridx = 0;
        c.gridwidth = 2;
        c.weightx = 1.0;
        panel.add(
                new WrapText(Constant.messages.getString("crimsoncaptcha.options.stripregexes")), c);
        c = row(2);
        c.gridx = 0;
        c.gridwidth = 2;
        c.weightx = 1.0;
        c.weighty = 1.0;
        c.fill = GridBagConstraints.BOTH;
        stripRegexArea = new JTextArea(5, 30);
        stripRegexArea.setToolTipText(
                Constant.messages.getString("crimsoncaptcha.options.stripregexes.tooltip"));
        panel.add(new JScrollPane(stripRegexArea), c);
        return panel;
    }

    private JPanel buildCatalogSection() {
        JPanel panel = section("crimsoncaptcha.options.group.catalog");
        GridBagConstraints c = row(0);
        c.gridx = 0;
        c.weightx = 0.0;
        panel.add(new JLabel(Constant.messages.getString("crimsoncaptcha.options.detectionspath")), c);
        c = row(0);
        c.gridx = 1;
        c.weightx = 1.0;
        detectionsPathField = new JTextField(18);
        detectionsPathField.setToolTipText(
                Constant.messages.getString("crimsoncaptcha.options.detectionspath.tooltip"));
        panel.add(detectionsPathField, c);
        c = row(0);
        c.gridx = 2;
        c.weightx = 0.0;
        c.fill = GridBagConstraints.NONE;
        JButton browse = new JButton(Constant.messages.getString("crimsoncaptcha.options.browse"));
        browse.addActionListener(e -> browseDetections());
        panel.add(browse, c);
        c = row(1);
        c.gridx = 0;
        c.gridwidth = 3;
        c.fill = GridBagConstraints.NONE;
        JButton reload = new JButton(Constant.messages.getString("crimsoncaptcha.options.reload"));
        reload.addActionListener(e -> reloadCatalogFromField());
        panel.add(reload, c);
        return panel;
    }

    private void browseDetections() {
        JFileChooser chooser = new JFileChooser();
        File current = new File(detectionsPathField.getText());
        if (current.getParentFile() != null) {
            chooser.setCurrentDirectory(current.getParentFile());
        }
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            detectionsPathField.setText(chooser.getSelectedFile().getAbsolutePath());
        }
    }

    private void reloadCatalogFromField() {
        extension.getCaptchaConfig().setUserDetectionsPath(detectionsPathField.getText().trim());
        extension.reloadDetectionCatalog();
        List<String> warnings = extension.getCatalog().getWarnings();
        if (warnings.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString(
                            "crimsoncaptcha.options.reload.ok",
                            extension.getCatalog().getVendors().size()),
                    Constant.messages.getString("crimsoncaptcha.options.title"),
                    JOptionPane.INFORMATION_MESSAGE);
        } else {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString(
                            "crimsoncaptcha.options.reload.warnings",
                            String.join("\n", warnings)),
                    Constant.messages.getString("crimsoncaptcha.options.title"),
                    JOptionPane.WARNING_MESSAGE);
        }
    }

    private void resetToDefaults() {
        passiveEnabled.setSelected(true);
        scopeOnly.setSelected(false);
        testAbsent.setSelected(true);
        testEmpty.setSelected(true);
        testGarbage.setSelected(true);
        testReplay.setSelected(true);
        testCrossContext.setSelected(true);
        testStale.setSelected(true);
        testBranch.setSelected(true);
        testHoneypot.setSelected(true);
        testVerb.setSelected(true);
        testFamilyCorrupt.setSelected(true);
        testCrossSession.setSelected(true);
        testDoubleUse.setSelected(true);
        stopOnRateLimit.setSelected(true);
        requireScopeRuns.setSelected(false);
        maxRequestsSpinner.setValue(CaptchaConfig.DEFAULT_MAX_REQUESTS);
        maxRunSpinner.setValue(CaptchaConfig.DEFAULT_MAX_REQUESTS_PER_RUN);
        maxHostSpinner.setValue(CaptchaConfig.DEFAULT_MAX_REQUESTS_PER_HOST);
        cooldownSpinner.setValue(CaptchaConfig.DEFAULT_HOST_COOLDOWN_MILLIS);
        paceSpinner.setValue(CaptchaConfig.DEFAULT_PACE_MILLIS);
        staleThresholdSpinner.setValue(CaptchaConfig.DEFAULT_STALE_SECONDS);
        maxTokensSpinner.setValue(CaptchaConfig.DEFAULT_MAX_TOKENS_PER_FORM);
        identityRegexField.setText(CaptchaConfig.DEFAULT_IDENTITY_REGEX);
        detectionsPathField.setText("");
        stripRegexArea.setText("");
    }

    @Override
    public String getHelpIndex() {
        return "crimsoncaptcha.options";
    }

    @Override
    public void initParam(Object obj) {
        CaptchaConfig config = extension.getCaptchaConfig();
        passiveEnabled.setSelected(config.isPassiveEnabled());
        scopeOnly.setSelected(config.isScopeOnlyCatalog());
        testAbsent.setSelected(config.isTestAbsent());
        testEmpty.setSelected(config.isTestEmpty());
        testGarbage.setSelected(config.isTestGarbage());
        testReplay.setSelected(config.isTestReplay());
        testCrossContext.setSelected(config.isTestCrossContext());
        testStale.setSelected(config.isTestStale());
        testBranch.setSelected(config.isTestBranch());
        testHoneypot.setSelected(config.isTestHoneypot());
        testVerb.setSelected(config.isTestVerb());
        testFamilyCorrupt.setSelected(config.isTestFamilyCorrupt());
        testCrossSession.setSelected(config.isTestCrossSession());
        testDoubleUse.setSelected(config.isTestDoubleUse());
        stopOnRateLimit.setSelected(config.isStopOnRateLimit());
        requireScopeRuns.setSelected(config.isRequireScopeForRuns());
        maxRequestsSpinner.setValue(config.getMaxRequestsPerAction());
        maxRunSpinner.setValue(config.getMaxRequestsPerRun());
        maxHostSpinner.setValue(config.getMaxRequestsPerHost());
        cooldownSpinner.setValue(config.getHostCooldownMillis());
        paceSpinner.setValue(config.getPaceMillis());
        staleThresholdSpinner.setValue(config.getStaleThresholdSeconds());
        maxTokensSpinner.setValue(config.getMaxTokensPerForm());
        identityRegexField.setText(config.getIdentityFieldRegex());
        detectionsPathField.setText(config.getUserDetectionsPath());
        stripRegexArea.setText(String.join("\n", config.getStripRegexes()));
    }

    @Override
    public void saveParam(Object obj) throws Exception {
        CaptchaConfig config = extension.getCaptchaConfig();

        // Validate everything before mutating live configuration so a rejected Save cannot
        // leave the extension half-updated.
        String identityRegex = identityRegexField.getText().trim();
        if (identityRegex.isEmpty()) {
            showError("crimsoncaptcha.options.invalidregex");
            throw new IllegalArgumentException("Identity regex must not be blank");
        }
        try {
            java.util.regex.Pattern.compile(identityRegex);
        } catch (java.util.regex.PatternSyntaxException e) {
            showError("crimsoncaptcha.options.invalidregex");
            throw e;
        }

        List<String> strips = new ArrayList<>();
        for (String line : stripRegexArea.getText().split("\\r?\\n")) {
            String expr = line.trim();
            if (expr.isEmpty()) {
                continue;
            }
            try {
                java.util.regex.Pattern.compile(expr);
            } catch (java.util.regex.PatternSyntaxException e) {
                JOptionPane.showMessageDialog(
                        this,
                        Constant.messages.getString(
                                "crimsoncaptcha.options.invalidstrip", expr, e.getMessage()),
                        Constant.messages.getString("crimsoncaptcha.options.title"),
                        JOptionPane.ERROR_MESSAGE);
                throw e;
            }
            strips.add(expr);
        }

        String path = detectionsPathField.getText().trim();
        boolean pathChanged = !path.equals(config.getUserDetectionsPath());

        config.setPassiveEnabled(passiveEnabled.isSelected());
        config.setScopeOnlyCatalog(scopeOnly.isSelected());
        config.setTestAbsent(testAbsent.isSelected());
        config.setTestEmpty(testEmpty.isSelected());
        config.setTestGarbage(testGarbage.isSelected());
        config.setTestReplay(testReplay.isSelected());
        config.setTestCrossContext(testCrossContext.isSelected());
        config.setTestStale(testStale.isSelected());
        config.setTestBranch(testBranch.isSelected());
        config.setTestHoneypot(testHoneypot.isSelected());
        config.setTestVerb(testVerb.isSelected());
        config.setTestFamilyCorrupt(testFamilyCorrupt.isSelected());
        config.setTestCrossSession(testCrossSession.isSelected());
        config.setTestDoubleUse(testDoubleUse.isSelected());
        config.setStopOnRateLimit(stopOnRateLimit.isSelected());
        config.setRequireScopeForRuns(requireScopeRuns.isSelected());
        config.setMaxRequestsPerAction((Integer) maxRequestsSpinner.getValue());
        config.setMaxRequestsPerRun((Integer) maxRunSpinner.getValue());
        config.setMaxRequestsPerHost((Integer) maxHostSpinner.getValue());
        config.setHostCooldownMillis((Integer) cooldownSpinner.getValue());
        config.setPaceMillis((Integer) paceSpinner.getValue());
        config.setStaleThresholdSeconds((Integer) staleThresholdSpinner.getValue());
        config.setMaxTokensPerForm((Integer) maxTokensSpinner.getValue());
        config.setIdentityFieldRegex(identityRegex);
        config.setUserDetectionsPath(path);
        config.setStripRegexes(strips);
        config.save();
        extension.syncNativeOptions();

        if (pathChanged) {
            extension.reloadDetectionCatalog();
            List<String> warnings = extension.getCatalog().getWarnings();
            if (!warnings.isEmpty()) {
                JOptionPane.showMessageDialog(
                        this,
                        Constant.messages.getString(
                                "crimsoncaptcha.options.reload.warnings",
                                String.join("\n", warnings)),
                        Constant.messages.getString("crimsoncaptcha.options.title"),
                        JOptionPane.WARNING_MESSAGE);
            }
        }
    }

    private void showError(String key) {
        JOptionPane.showMessageDialog(
                this,
                Constant.messages.getString(key),
                Constant.messages.getString("crimsoncaptcha.options.title"),
                JOptionPane.ERROR_MESSAGE);
    }
}
