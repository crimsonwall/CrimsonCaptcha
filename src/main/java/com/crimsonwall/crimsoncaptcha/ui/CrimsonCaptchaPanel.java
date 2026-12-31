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

import org.zaproxy.zap.utils.ZapHtmlLabel;
import com.crimsonwall.crimsoncaptcha.config.CaptchaConfig;
import com.crimsonwall.crimsoncaptcha.ExtensionCrimsonCaptcha;
import com.crimsonwall.crimsoncaptcha.alert.FindingType;
import com.crimsonwall.crimsoncaptcha.catalog.ControlStore;
import com.crimsonwall.crimsoncaptcha.catalog.FormControlRecord;
import com.crimsonwall.crimsoncaptcha.state.EvidenceExporter;
import com.crimsonwall.crimsoncaptcha.test.ResponseComparator.Verdict;
import com.crimsonwall.crimsoncaptcha.test.TestOutcome;
import com.crimsonwall.crimsoncaptcha.test.TestPreset;
import com.crimsonwall.crimsoncaptcha.test.TestingService;
import com.crimsonwall.crimsoncaptcha.test.RunPolicy;
import com.crimsonwall.crimsoncaptcha.test.TestRunResult;
import com.crimsonwall.crimsoncaptcha.test.TestType;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.DefaultListCellRenderer;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.KeyStroke;
import javax.swing.ListSelectionModel;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.AbstractPanel;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.alert.ExtensionAlert;
import org.zaproxy.zap.extension.help.ExtensionHelp;
import org.zaproxy.zap.view.ZapTable;

/**
 * Work panel listing every catalogued anti-automation control and running the enforcement tests
 * on demand, with per-probe outcomes, request/response inspection and response diffs.
 */
public final class CrimsonCaptchaPanel extends AbstractPanel {

    private static final long serialVersionUID = 1L;

    private static final Logger LOGGER = LogManager.getLogger(CrimsonCaptchaPanel.class);

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    private static final Color COLOR_HIGH = new Color(190, 30, 30);
    private static final Color COLOR_MEDIUM = new Color(180, 105, 0);
    private static final Color COLOR_LOW = new Color(40, 90, 190);
    private static final Color COLOR_GOOD = new Color(20, 130, 60);
    private static final Color COLOR_MUTED = new Color(120, 120, 120);

    private final transient ExtensionCrimsonCaptcha extension;
    private final transient ControlStore.Listener storeListener = this::scheduleCatalogReload;

    private boolean suppressSelectionEvents;
    private boolean hadControls;

    private CatalogTableModel catalogModel;
    private OutcomeTableModel outcomeModel;
    private ZapTable catalogTable;
    private JTable outcomeTable;
    private JTextArea summaryArea;
    private JTextArea requestArea;
    private JTextArea responseArea;
    private JTextArea diffArea;
    private JTextField filterField;
    private JComboBox<String> hostFilterCombo;
    private boolean updatingHostFilter;
    private JCheckBox onlyFindingsBox;
    private JCheckBox dryRunBox;
    private JButton testSelectedButton;
    private JButton testHostButton;
    private JButton testAllButton;
    private JButton testInScopeButton;
    private JButton stopButton;
    private JButton clearButton;
    private JButton exportButton;
    private JButton helpButton;
    private JButton baselineButton;
    private JButton baselineHistoryButton;
    private JButton probesButton;
    private JButton viewAlertsButton;
    private JComboBox<TestPreset> presetCombo;
    private EnumSet<TestType> customTests;
    private JPanel introBanner;
    private JPanel resultBanner;
    private JLabel resultLabel;
    private JLabel statusLabel;
    private JLabel countLabel;
    private JLabel emptyLabel;
    private JProgressBar progressBar;
    private JPanel catalogCard;
    private CardLayout catalogCardLayout;
    private JTabbedPane detailTabs;
    private Timer catalogRefreshTimer;

    /** Marker so our replays are recognisable and never re-processed as genuine traffic. */
    public static final String REPLAY_MARKER = ExtensionCrimsonCaptcha.REPLAY_MARKER;

    public CrimsonCaptchaPanel(ExtensionCrimsonCaptcha extension) {
        this.extension = extension;
        setName(Constant.messages.getString("crimsoncaptcha.panel.title"));
        setIcon(ExtensionCrimsonCaptcha.getIcon());
        setLayout(new BorderLayout());

        catalogModel = new CatalogTableModel();
        catalogTable = new ZapTable(catalogModel);
        catalogTable.setAutoCreateRowSorter(true);
        catalogTable.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        catalogTable.getColumnModel().getColumn(0).setPreferredWidth(125);
        catalogTable.getColumnModel().getColumn(1).setPreferredWidth(250);
        catalogTable.getColumnModel().getColumn(2).setPreferredWidth(55);
        catalogTable.getColumnModel().getColumn(3).setPreferredWidth(125);
        catalogTable.getColumnModel().getColumn(4).setPreferredWidth(145);
        catalogTable.getColumnModel().getColumn(5).setPreferredWidth(145);
        catalogTable.getColumnModel().getColumn(6).setPreferredWidth(130);
        catalogTable.getColumnModel().getColumn(7).setPreferredWidth(55);
        catalogTable.getColumnModel().getColumn(8).setPreferredWidth(70);
        catalogTable.getColumnModel().getColumn(9).setPreferredWidth(130);
        catalogTable.getColumnModel().getColumn(10).setPreferredWidth(220);
        catalogTable.setDefaultRenderer(Object.class, new CatalogFindingsRenderer());
        catalogTable
                .getSelectionModel()
                .addListSelectionListener(
                        e -> {
                            if (!e.getValueIsAdjusting()
                                    && !isTestingRunning()
                                    && !suppressSelectionEvents) {
                                showSelectedRecordOutcomes();
                            }
                        });

        outcomeModel = new OutcomeTableModel();
        outcomeTable = new ZapTable(outcomeModel);
        outcomeTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        outcomeTable.setAutoCreateRowSorter(true);
        outcomeTable.getColumnModel().getColumn(0).setPreferredWidth(150);
        outcomeTable.getColumnModel().getColumn(1).setPreferredWidth(260);
        outcomeTable.getColumnModel().getColumn(2).setPreferredWidth(210);
        outcomeTable.getColumnModel().getColumn(3).setPreferredWidth(220);
        outcomeTable.getColumnModel().getColumn(4).setPreferredWidth(180);
        outcomeTable.setDefaultRenderer(Object.class, new OutcomeRenderer());
        installOutcomePopup();
        outcomeTable
                .getSelectionModel()
                .addListSelectionListener(
                        e -> {
                            if (!e.getValueIsAdjusting()) {
                                showOutcomeDetail();
                            }
                        });

        summaryArea = textArea();
        requestArea = textArea();
        responseArea = textArea();
        diffArea = textArea();
        detailTabs = new JTabbedPane();
        detailTabs.addTab(
                Constant.messages.getString("crimsoncaptcha.panel.tab.summary"),
                new JScrollPane(summaryArea));
        detailTabs.addTab(
                Constant.messages.getString("crimsoncaptcha.panel.tab.request"),
                new JScrollPane(requestArea));
        detailTabs.addTab(
                Constant.messages.getString("crimsoncaptcha.panel.tab.response"),
                new JScrollPane(responseArea));
        detailTabs.addTab(
                Constant.messages.getString("crimsoncaptcha.panel.tab.diff"),
                new JScrollPane(diffArea));
        baselineButton =
                new JButton(Constant.messages.getString("crimsoncaptcha.panel.baseline.button"));
        baselineButton.setToolTipText(
                Constant.messages.getString("crimsoncaptcha.panel.baseline.button.tooltip"));
        baselineButton.setEnabled(false);
        baselineButton.addActionListener(e -> chooseBaselineForSelected());
        baselineHistoryButton =
                new JButton(Constant.messages.getString("crimsoncaptcha.panel.baseline.history"));
        baselineHistoryButton.setToolTipText(
                Constant.messages.getString("crimsoncaptcha.panel.baseline.history.tooltip"));
        baselineHistoryButton.setEnabled(false);
        baselineHistoryButton.addActionListener(e -> showBaselineHistory());
        JButton copyTabButton =
                new JButton(Constant.messages.getString("crimsoncaptcha.panel.copy.tab"));
        copyTabButton.setToolTipText(
                Constant.messages.getString("crimsoncaptcha.panel.copy.tab.tooltip"));
        copyTabButton.addActionListener(e -> copyCurrentDetailTab());
        JPanel detailHeader = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 2));
        detailHeader.add(baselineButton);
        detailHeader.add(baselineHistoryButton);
        detailHeader.add(copyTabButton);
        JPanel detailPanel = new JPanel(new BorderLayout());
        detailPanel.add(detailHeader, BorderLayout.NORTH);
        detailPanel.add(detailTabs, BorderLayout.CENTER);

        JSplitPane outcomesSplit =
                new JSplitPane(
                        JSplitPane.VERTICAL_SPLIT,
                        new JScrollPane(outcomeTable),
                        detailPanel);
        outcomesSplit.setResizeWeight(0.45);

        // The text is fixed. ZAP shows HTML only in this label type.
        emptyLabel = new ZapHtmlLabel("");
        emptyLabel.setHorizontalAlignment(SwingConstants.CENTER);
        emptyLabel.setForeground(COLOR_MUTED);
        JPanel emptyPanel = new JPanel(new BorderLayout());
        emptyPanel.add(emptyLabel, BorderLayout.CENTER);
        catalogCardLayout = new CardLayout();
        catalogCard = new JPanel(catalogCardLayout);
        catalogCard.add(new JScrollPane(catalogTable), "table");
        catalogCard.add(emptyPanel, "empty");

        JSplitPane split =
                new JSplitPane(JSplitPane.VERTICAL_SPLIT, catalogCard, outcomesSplit);
        split.setResizeWeight(0.45);

        JPanel north = new JPanel(new BorderLayout());
        north.add(buildIntroBanner(), BorderLayout.NORTH);
        north.add(buildToolbar(), BorderLayout.CENTER);
        north.add(buildResultBanner(), BorderLayout.SOUTH);
        add(north, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
        add(buildStatusBar(), BorderLayout.SOUTH);

        // Restore lightweight UI state (filter, findings toggle, preset, column widths).
        com.crimsonwall.crimsoncaptcha.config.CaptchaConfig cfg = extension.getCaptchaConfig();
        filterField.setText(cfg.getUiFilter());
        onlyFindingsBox.setSelected(cfg.isUiOnlyFindings());
        presetCombo.setSelectedItem(TestPreset.fromName(cfg.getUiPreset()));
        applySavedColumnWidths(cfg.getUiColumnWidths());

        extension.getControlStore().addListener(storeListener);

        MouseAdapter adapter =
                new MouseAdapter() {
                    @Override
                    public void mouseClicked(MouseEvent e) {
                        if (e.getClickCount() == 2
                                && catalogTable.rowAtPoint(e.getPoint()) >= 0
                                && catalogTable.columnAtPoint(e.getPoint()) > 0) {
                            runSelected();
                        }
                    }

                    @Override
                    public void mousePressed(MouseEvent e) {
                        maybeShowCatalogPopup(e);
                    }

                    @Override
                    public void mouseReleased(MouseEvent e) {
                        maybeShowCatalogPopup(e);
                    }
                };
        catalogTable.addMouseListener(adapter);
        installKeyBindings();

        catalogRefreshTimer = new Timer(150, e -> reloadCatalog());
        catalogRefreshTimer.setRepeats(false);
        reloadCatalog();
    }

    private JTextArea textArea() {
        JTextArea area = new JTextArea();
        area.setEditable(false);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        area.setLineWrap(false);
        return area;
    }

    private JPanel buildToolbar() {
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        testSelectedButton = new JButton(Constant.messages.getString("crimsoncaptcha.panel.testselected"));
        testSelectedButton.setToolTipText(
                Constant.messages.getString("crimsoncaptcha.panel.testselected.tooltip"));
        testSelectedButton.addActionListener(e -> runSelected());

        testHostButton = new JButton(Constant.messages.getString("crimsoncaptcha.panel.testhost"));
        testHostButton.setToolTipText(
                Constant.messages.getString("crimsoncaptcha.panel.testhost.tooltip"));
        testHostButton.addActionListener(e -> runHost());

        testAllButton = new JButton(Constant.messages.getString("crimsoncaptcha.panel.testall"));
        testAllButton.setToolTipText(
                Constant.messages.getString("crimsoncaptcha.panel.testall.tooltip"));
        testAllButton.addActionListener(e -> runAll());

        testInScopeButton =
                new JButton(Constant.messages.getString("crimsoncaptcha.panel.testinscope"));
        testInScopeButton.setToolTipText(
                Constant.messages.getString("crimsoncaptcha.panel.testinscope.tooltip"));
        testInScopeButton.addActionListener(e -> runInScope());

        stopButton = new JButton(Constant.messages.getString("crimsoncaptcha.panel.stop"));
        stopButton.setToolTipText(Constant.messages.getString("crimsoncaptcha.panel.stop.tooltip"));
        stopButton.setEnabled(false);
        stopButton.addActionListener(
                e -> {
                    extension.getTestingService().cancel();
                    stopButton.setEnabled(false);
                    statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.stopping"));
                });

        clearButton = new JButton(Constant.messages.getString("crimsoncaptcha.panel.clear"));
        clearButton.setToolTipText(Constant.messages.getString("crimsoncaptcha.panel.clear.tooltip"));
        clearButton.addActionListener(e -> clearAll());

        exportButton = new JButton(Constant.messages.getString("crimsoncaptcha.panel.export"));
        exportButton.setToolTipText(Constant.messages.getString("crimsoncaptcha.panel.export.tooltip"));
        exportButton.addActionListener(e -> exportJson());

        presetCombo = new JComboBox<>(TestPreset.values());
        presetCombo.setToolTipText(Constant.messages.getString("crimsoncaptcha.panel.preset.tooltip"));
        presetCombo.setRenderer(
                new DefaultListCellRenderer() {
                    private static final long serialVersionUID = 1L;

                    @Override
                    public Component getListCellRendererComponent(
                            JList<?> list,
                            Object value,
                            int index,
                            boolean isSelected,
                            boolean cellHasFocus) {
                        Object display =
                                value instanceof TestPreset
                                        ? Constant.messages.getString(
                                                ((TestPreset) value).getLabelKey())
                                        : value;
                        return super.getListCellRendererComponent(
                                list, display, index, isSelected, cellHasFocus);
                    }
                });

        hostFilterCombo = new JComboBox<>();
        hostFilterCombo.setPrototypeDisplayValue("example.com");
        hostFilterCombo.setToolTipText(
                Constant.messages.getString("crimsoncaptcha.panel.hostfilter.tooltip"));
        hostFilterCombo.addActionListener(
                e -> {
                    if (!updatingHostFilter) {
                        applyFilter();
                    }
                });

        filterField = new JTextField(18);
        filterField.setToolTipText(Constant.messages.getString("crimsoncaptcha.panel.filter.tooltip"));
        filterField
                .getDocument()
                .addDocumentListener(
                        new DocumentListener() {
                            @Override
                            public void insertUpdate(DocumentEvent e) {
                                applyFilter();
                            }

                            @Override
                            public void removeUpdate(DocumentEvent e) {
                                applyFilter();
                            }

                            @Override
                            public void changedUpdate(DocumentEvent e) {
                                applyFilter();
                            }
                        });
        onlyFindingsBox = new JCheckBox(Constant.messages.getString("crimsoncaptcha.panel.onlyfindings"));
        onlyFindingsBox.addActionListener(e -> applyFilter());
        dryRunBox = new JCheckBox(Constant.messages.getString("crimsoncaptcha.panel.dryrun"));
        dryRunBox.setToolTipText(Constant.messages.getString("crimsoncaptcha.panel.dryrun.tooltip"));

        helpButton = new JButton(Constant.messages.getString("crimsoncaptcha.panel.help"));
        helpButton.setToolTipText(Constant.messages.getString("crimsoncaptcha.panel.help.tooltip"));
        helpButton.addActionListener(e -> showHelp());

        probesButton = new JButton(Constant.messages.getString("crimsoncaptcha.panel.probes"));
        probesButton.setToolTipText(
                Constant.messages.getString("crimsoncaptcha.panel.probes.tooltip"));
        probesButton.addActionListener(e -> editProbes());
        presetCombo.addActionListener(
                e -> {
                    customTests = null;
                    updateProbesButton();
                });

        toolbar.add(new JLabel(Constant.messages.getString("crimsoncaptcha.panel.preset")));
        toolbar.add(presetCombo);
        toolbar.add(probesButton);
        toolbar.add(testSelectedButton);
        toolbar.add(testHostButton);
        toolbar.add(testAllButton);
        toolbar.add(testInScopeButton);
        toolbar.add(stopButton);
        toolbar.add(clearButton);
        toolbar.add(exportButton);
        toolbar.add(new JLabel(Constant.messages.getString("crimsoncaptcha.panel.hostfilter")));
        toolbar.add(hostFilterCombo);
        toolbar.add(new JLabel(Constant.messages.getString("crimsoncaptcha.panel.filter")));
        toolbar.add(filterField);
        toolbar.add(onlyFindingsBox);
        toolbar.add(dryRunBox);
        toolbar.add(helpButton);
        return toolbar;
    }

    private JPanel buildIntroBanner() {
        introBanner = new JPanel(new BorderLayout(8, 0));
        introBanner.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, Color.LIGHT_GRAY),
                        BorderFactory.createEmptyBorder(4, 8, 4, 8)));
        introBanner.setBackground(new Color(250, 248, 232));
        // The text is fixed. ZAP shows HTML only in this label type.
        JLabel text = new ZapHtmlLabel(Constant.messages.getString("crimsoncaptcha.panel.intro"));
        text.setForeground(new Color(70, 60, 20));
        JButton help = new JButton(Constant.messages.getString("crimsoncaptcha.panel.help"));
        help.addActionListener(e -> showHelp());
        JButton dismiss = new JButton(Constant.messages.getString("crimsoncaptcha.panel.intro.dismiss"));
        dismiss.addActionListener(
                e -> {
                    introBanner.setVisible(false);
                    extension.getCaptchaConfig().setShowIntro(false);
                    extension.getCaptchaConfig().save();
                });
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        buttons.setOpaque(false);
        buttons.add(help);
        buttons.add(dismiss);
        introBanner.add(text, BorderLayout.CENTER);
        introBanner.add(buttons, BorderLayout.EAST);
        introBanner.setVisible(extension.getCaptchaConfig().isShowIntro());
        return introBanner;
    }

    private JPanel buildResultBanner() {
        resultBanner = new JPanel(new BorderLayout(8, 0));
        resultBanner.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, Color.LIGHT_GRAY),
                        BorderFactory.createEmptyBorder(3, 8, 3, 8)));
        resultLabel = new JLabel(" ");
        viewAlertsButton =
                new JButton(Constant.messages.getString("crimsoncaptcha.panel.result.viewalerts"));
        viewAlertsButton.addActionListener(e -> showAlertsTab());
        resultBanner.add(resultLabel, BorderLayout.CENTER);
        resultBanner.add(viewAlertsButton, BorderLayout.EAST);
        resultBanner.setVisible(false);
        return resultBanner;
    }

    private void showAlertsTab() {
        try {
            Control control = Control.getSingleton();
            if (control != null) {
                ExtensionAlert extAlert =
                        control.getExtensionLoader().getExtension(ExtensionAlert.class);
                if (extAlert != null) {
                    extAlert.setAlertTabFocus();
                    return;
                }
            }
        } catch (RuntimeException e) {
            LOGGER.debug("Could not focus Alerts tab", e);
        }
        statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.result.alerts.unavailable"));
    }

    private TestPreset currentPreset() {
        Object selected = presetCombo == null ? null : presetCombo.getSelectedItem();
        return selected instanceof TestPreset ? (TestPreset) selected : TestPreset.FULL;
    }

    private EnumSet<TestType> currentTests() {
        if (customTests != null && !customTests.isEmpty()) {
            return EnumSet.copyOf(customTests);
        }
        return currentPreset().tests();
    }

    private void updateProbesButton() {
        if (probesButton == null) {
            return;
        }
        probesButton.setText(
                Constant.messages.getString(
                        customTests == null
                                ? "crimsoncaptcha.panel.probes"
                                : "crimsoncaptcha.panel.probes.custom"));
    }

    private void editProbes() {
        EnumSet<TestType> selected = currentTests();
        JPanel grid = new JPanel(new java.awt.GridLayout(0, 2, 6, 2));
        java.util.Map<TestType, JCheckBox> boxes = new java.util.EnumMap<>(TestType.class);
        for (TestType type : TestType.values()) {
            JCheckBox box = new JCheckBox(testLabel(type));
            box.setSelected(selected.contains(type));
            boxes.put(type, box);
            grid.add(box);
        }
        int result =
                JOptionPane.showConfirmDialog(
                        this,
                        grid,
                        Constant.messages.getString("crimsoncaptcha.panel.probes.dialog"),
                        JOptionPane.OK_CANCEL_OPTION,
                        JOptionPane.PLAIN_MESSAGE);
        if (result != JOptionPane.OK_OPTION) {
            return;
        }
        EnumSet<TestType> picked = EnumSet.noneOf(TestType.class);
        for (java.util.Map.Entry<TestType, JCheckBox> e : boxes.entrySet()) {
            if (e.getValue().isSelected()) {
                picked.add(e.getKey());
            }
        }
        if (picked.isEmpty()) {
            statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.probes.empty"));
            return;
        }
        customTests = picked;
        updateProbesButton();
    }

    private void applySavedColumnWidths(String saved) {
        if (saved == null || saved.isBlank()) {
            return;
        }
        String[] parts = saved.split(",");
        if (parts.length != catalogTable.getColumnModel().getColumnCount()) {
            return;
        }
        try {
            for (int i = 0; i < parts.length; i++) {
                int width = Integer.parseInt(parts[i].trim());
                if (width > 0) {
                    catalogTable.getColumnModel().getColumn(i).setPreferredWidth(width);
                }
            }
        } catch (NumberFormatException ignored) {
            // Keep defaults on malformed persisted widths.
        }
    }

    private String captureColumnWidths() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < catalogTable.getColumnModel().getColumnCount(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(catalogTable.getColumnModel().getColumn(i).getWidth());
        }
        return sb.toString();
    }

    private void showHelp() {
        try {
            ExtensionHelp.showHelp("crimsoncaptcha.panel");
        } catch (RuntimeException e) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString("crimsoncaptcha.panel.help.unavailable"),
                    Constant.messages.getString("crimsoncaptcha.panel.title"),
                    JOptionPane.INFORMATION_MESSAGE);
        }
    }

    private void installKeyBindings() {
        javax.swing.InputMap keys = getInputMap(WHEN_ANCESTOR_OF_FOCUSED_COMPONENT);
        keys.put(KeyStroke.getKeyStroke(KeyEvent.VK_F, java.awt.event.InputEvent.CTRL_DOWN_MASK), "focusFilter");
        keys.put(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), "clearFilter");
        keys.put(KeyStroke.getKeyStroke(KeyEvent.VK_F5, 0), "runSelected");
        getActionMap()
                .put(
                        "focusFilter",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                filterField.requestFocusInWindow();
                                filterField.selectAll();
                            }
                        });
        getActionMap()
                .put(
                        "clearFilter",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                if (!filterField.getText().isEmpty()
                                        || onlyFindingsBox.isSelected()) {
                                    filterField.setText("");
                                    onlyFindingsBox.setSelected(false);
                                } else {
                                    catalogTable.requestFocusInWindow();
                                }
                            }
                        });
        getActionMap()
                .put(
                        "runSelected",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                runSelected();
                            }
                        });
    }

    private void maybeShowCatalogPopup(MouseEvent e) {
        if (!e.isPopupTrigger()) {
            return;
        }
        int viewRow = catalogTable.rowAtPoint(e.getPoint());
        if (viewRow >= 0) {
            catalogTable.setRowSelectionInterval(viewRow, viewRow);
        }
        FormControlRecord record = selectedRecord();
        if (record == null) {
            return;
        }
        JPopupMenu popup = new JPopupMenu();
        JMenuItem testItem =
                new JMenuItem(Constant.messages.getString("crimsoncaptcha.panel.testselected"));
        testItem.addActionListener(a -> runSelected());
        popup.add(testItem);
        JMenuItem retestFailures =
                new JMenuItem(Constant.messages.getString("crimsoncaptcha.panel.retestfindings"));
        retestFailures.addActionListener(a -> runFailures());
        popup.add(retestFailures);
        popup.addSeparator();
        addCopyItem(
                popup,
                "crimsoncaptcha.panel.copy.actionurl",
                record.getActionUrl());
        addCopyItem(
                popup,
                "crimsoncaptcha.panel.copy.tokencarrier",
                tokenCarrierText(record));
        addCopyItem(popup, "crimsoncaptcha.panel.copy.vendor", record.getVendorName());
        if (record.getSiteKey() != null) {
            addCopyItem(popup, "crimsoncaptcha.panel.copy.sitekey", record.getSiteKey());
        }
        popup.show(e.getComponent(), e.getX(), e.getY());
    }

    private void addCopyItem(JPopupMenu popup, String labelKey, String value) {
        JMenuItem item = new JMenuItem(Constant.messages.getString(labelKey));
        item.setEnabled(value != null && !value.isEmpty());
        item.addActionListener(a -> copyToClipboard(value));
        popup.add(item);
    }

    private void installOutcomePopup() {
        outcomeTable.addMouseListener(
                new MouseAdapter() {
                    @Override
                    public void mousePressed(MouseEvent e) {
                        maybeShowOutcomePopup(e);
                    }

                    @Override
                    public void mouseReleased(MouseEvent e) {
                        maybeShowOutcomePopup(e);
                    }
                });
    }

    private void maybeShowOutcomePopup(MouseEvent e) {
        if (!e.isPopupTrigger()) {
            return;
        }
        int viewRow = outcomeTable.rowAtPoint(e.getPoint());
        if (viewRow >= 0) {
            outcomeTable.setRowSelectionInterval(viewRow, viewRow);
        }
        int selectedView = outcomeTable.getSelectedRow();
        if (selectedView < 0) {
            return;
        }
        int modelRow = outcomeTable.convertRowIndexToModel(selectedView);
        TestOutcome outcome = outcomeModel.outcomeAt(modelRow);
        if (outcome == null) {
            return;
        }
        JPopupMenu popup = new JPopupMenu();
        JMenuItem copySummary =
                new JMenuItem(Constant.messages.getString("crimsoncaptcha.panel.copy.summary"));
        copySummary.addActionListener(a -> copyToClipboard(summaryArea.getText()));
        popup.add(copySummary);
        JMenuItem copyResponse =
                new JMenuItem(Constant.messages.getString("crimsoncaptcha.panel.copy.response"));
        copyResponse.setEnabled(!outcome.getResponseBodySnippet().isEmpty());
        copyResponse.addActionListener(a -> copyToClipboard(outcome.getResponseBodySnippet()));
        popup.add(copyResponse);
        popup.show(e.getComponent(), e.getX(), e.getY());
    }

    private void copyCurrentDetailTab() {
        int index = detailTabs.getSelectedIndex();
        if (index < 0) {
            return;
        }
        Component component = detailTabs.getComponentAt(index);
        if (component instanceof JScrollPane) {
            Component view = ((JScrollPane) component).getViewport().getView();
            if (view instanceof JTextArea) {
                copyToClipboard(((JTextArea) view).getText());
            }
        }
    }

    private void copyToClipboard(String text) {
        if (text == null || text.isEmpty()) {
            return;
        }
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text), null);
        statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.copied"));
    }

    private JPanel buildStatusBar() {
        JPanel bar = new JPanel(new BorderLayout(8, 0));
        statusLabel = new JLabel(" ");
        countLabel = new JLabel(" ");
        progressBar = new JProgressBar(0, 1);
        progressBar.setStringPainted(true);
        progressBar.setVisible(false);
        progressBar.setPreferredSize(new java.awt.Dimension(180, 18));
        JPanel east = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        east.add(countLabel);
        east.add(progressBar);
        bar.add(statusLabel, BorderLayout.CENTER);
        bar.add(east, BorderLayout.EAST);
        return bar;
    }

    private void applyFilter() {
        catalogModel.setFilter(
                filterField.getText(), onlyFindingsBox.isSelected(), selectedHostFilter());
        updateCatalogCard();
    }

    private String selectedHostFilter() {
        Object selected = hostFilterCombo == null ? null : hostFilterCombo.getSelectedItem();
        return selected == null ? "" : selected.toString();
    }

    private void updateHostFilter() {
        if (hostFilterCombo == null) {
            return;
        }
        String all = Constant.messages.getString("crimsoncaptcha.panel.hostfilter.all");
        String previous = selectedHostFilter();
        java.util.TreeSet<String> hosts = new java.util.TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        for (FormControlRecord r : extension.getControlStore().all()) {
            if (r.getHost() != null && !r.getHost().isBlank()) {
                hosts.add(r.getHost());
            }
        }
        updatingHostFilter = true;
        try {
            hostFilterCombo.removeAllItems();
            hostFilterCombo.addItem(all);
            for (String host : hosts) {
                hostFilterCombo.addItem(host);
            }
            if (!previous.isEmpty() && hosts.contains(previous)) {
                hostFilterCombo.setSelectedItem(previous);
            } else {
                hostFilterCombo.setSelectedIndex(0);
            }
        } finally {
            updatingHostFilter = false;
        }
    }

    private void updateCatalogCard() {
        if (catalogCardLayout == null) {
            return;
        }
        if (catalogModel.allCount() == 0) {
            emptyLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.empty.html"));
            catalogCardLayout.show(catalogCard, "empty");
        } else if (catalogModel.getRowCount() == 0) {
            emptyLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.nofilter.html"));
            catalogCardLayout.show(catalogCard, "empty");
        } else {
            catalogCardLayout.show(catalogCard, "table");
        }
    }

    private void updateCounts() {
        if (countLabel == null) {
            return;
        }
        List<FormControlRecord> all = extension.getControlStore().all();
        int withFindings = 0;
        for (FormControlRecord r : all) {
            if (!r.getFindings().isEmpty()) {
                withFindings++;
            }
        }
        countLabel.setText(
                Constant.messages.getString("crimsoncaptcha.panel.count", all.size(), withFindings));
    }

    private void scheduleCatalogReload() {
        if (catalogRefreshTimer == null) {
            return;
        }
        if (SwingUtilities.isEventDispatchThread()) {
            catalogRefreshTimer.restart();
        } else {
            SwingUtilities.invokeLater(catalogRefreshTimer::restart);
        }
    }

    private void reloadCatalog() {
        String selectedKey = selectedRecordKey();
        updateHostFilter();
        suppressSelectionEvents = true;
        try {
            catalogModel.setAllRecords(extension.getControlStore().all());
            catalogModel.setFilter(
                    filterField.getText(), onlyFindingsBox.isSelected(), selectedHostFilter());
            if (selectedKey != null) {
                selectRecordInView(selectedKey);
            }
        } finally {
            suppressSelectionEvents = false;
        }
        updateCatalogCard();
        updateCounts();
        boolean hasControls = catalogModel.allCount() > 0;
        if (!hadControls
                && hasControls
                && !isTestingRunning()
                && catalogModel.getRowCount() > 0
                && catalogTable.getSelectedRow() < 0) {
            // Natural first-run flow: bring the first catalogued control into focus.
            String firstKey = catalogModel.recordAt(0).getKey();
            if (selectRecordInView(firstKey)) {
                showSelectedRecordOutcomes();
            }
        }
        hadControls = hasControls;
        if (!isTestingRunning() && extension.getControlStore().size() == 0) {
            statusLabel.setText(" ");
        }
    }

    private boolean isTestingRunning() {
        return extension.getTestingService().isRunning();
    }

    private String selectedRecordKey() {
        FormControlRecord record = selectedRecord();
        return record == null ? null : record.getKey();
    }

    private boolean selectRecordInView(String key) {
        int modelRow = catalogModel.indexOfKey(key);
        if (modelRow < 0) {
            return false;
        }
        int viewRow = catalogTable.convertRowIndexToView(modelRow);
        if (viewRow >= 0) {
            catalogTable.setRowSelectionInterval(viewRow, viewRow);
            catalogTable.scrollRectToVisible(catalogTable.getCellRect(viewRow, 0, true));
            return true;
        }
        return false;
    }

    /** Selects a catalogued record by key (used by the history popup menu). */
    public void selectRecord(String key) {
        reloadCatalog();
        if (!selectRecordInView(key)) {
            // The record may not have been catalogued yet in the panel snapshot.
            catalogModel.setAllRecords(extension.getControlStore().all());
            selectRecordInView(key);
        }
    }

    /** Called after the popup sets a happy baseline: stale outcomes are discarded and the row is shown. */
    public void recordBaselineSet(String key) {
        Runnable update =
                () -> {
                    extension.getTestingService().removeResult(key);
                    reloadCatalog();
                    if (selectRecordInView(key)) {
                        showSelectedRecordOutcomes();
                        FormControlRecord record = selectedRecord();
                        if (record != null) {
                            statusLabel.setText(
                                    Constant.messages.getString(
                                            "crimsoncaptcha.panel.baseline.set",
                                            record.getActionUrl()));
                        }
                    }
                    updateCounts();
                };
        if (SwingUtilities.isEventDispatchThread()) {
            update.run();
        } else {
            SwingUtilities.invokeLater(update);
        }
    }

    private FormControlRecord selectedRecord() {
        int viewRow = catalogTable.getSelectedRow();
        if (viewRow < 0) {
            return null;
        }
        int modelRow = catalogTable.convertRowIndexToModel(viewRow);
        return catalogModel.recordAt(modelRow);
    }

    private List<FormControlRecord> selectedRecords() {
        List<FormControlRecord> out = new ArrayList<>();
        for (int viewRow : catalogTable.getSelectedRows()) {
            int modelRow = catalogTable.convertRowIndexToModel(viewRow);
            FormControlRecord r = catalogModel.recordAt(modelRow);
            if (r != null) {
                out.add(r);
            }
        }
        return out;
    }

    private void showSelectedRecordOutcomes() {
        FormControlRecord record = selectedRecord();
        updateBaselineButton(record);
        if (record == null) {
            outcomeModel.setOutcomes(List.of());
            clearDetail();
            return;
        }
        TestRunResult result = extension.getTestingService().getResult(record.getKey());
        outcomeModel.setOutcomes(
                result == null ? List.of() : new ArrayList<>(result.getOutcomes()));
        clearDetail();
    }

    private void updateBaselineButton(FormControlRecord record) {
        if (baselineButton == null) {
            return;
        }
        baselineButton.setEnabled(record != null);
        if (baselineHistoryButton != null) {
            baselineHistoryButton.setEnabled(
                    record != null && !record.getBaselineHistory().isEmpty());
        }
        baselineButton.setText(
                Constant.messages.getString(
                        record != null && record.getHappyFingerprint() != null
                                ? "crimsoncaptcha.panel.baseline.change"
                                : "crimsoncaptcha.panel.baseline.button"));
    }

    private static final class BaselineCandidate {
        final HttpMessage message;
        final String label;

        BaselineCandidate(HttpMessage message, String label) {
            this.message = message;
            this.label = label;
        }

        @Override
        public String toString() {
            return label;
        }
    }

    private void chooseBaselineForSelected() {
        FormControlRecord record = selectedRecord();
        if (record == null) {
            return;
        }
        List<BaselineCandidate> candidates = new ArrayList<>();
        try {
            if (Control.getSingleton() != null) {
                Model model = Model.getSingleton();
                long sessionId = model.getSession().getSessionId();
                List<Integer> ids =
                        model.getDb().getTableHistory().getHistoryIds(sessionId);
                int start = Math.max(0, ids.size() - 250);
                for (int i = ids.size() - 1; i >= start && candidates.size() < 100; i--) {
                    int id = ids.get(i);
                    try {
                        HttpMessage msg = new HistoryReference(id).getHttpMessage();
                        if (msg == null
                                || msg.getRequestHeader() == null
                                || msg.getResponseHeader() == null
                                || msg.getResponseHeader().isEmpty()) {
                            continue;
                        }
                        String key =
                                ControlStore.keyFor(
                                        msg.getRequestHeader().getMethod(),
                                        ControlStore.urlKeyOf(msg));
                        if (!key.equals(record.getKey())) {
                            continue;
                        }
                        String preview =
                                msg.getResponseBody() == null
                                        ? ""
                                        : msg.getResponseBody().toString().replaceAll("\\s+", " ").trim();
                        if (preview.length() > 80) {
                            preview = preview.substring(0, 80) + "...";
                        }
                        String label =
                                "HTTP "
                                        + msg.getResponseHeader().getStatusCode()
                                        + "  ·  "
                                        + msg.getRequestHeader().getMethod()
                                        + " "
                                        + msg.getRequestHeader().getURI()
                                        + (preview.isEmpty() ? "" : "  ·  " + preview);
                        candidates.add(new BaselineCandidate(msg, label));
                    } catch (Exception ignored) {
                        // Skip history entries that can no longer be loaded.
                    }
                }
            }
        } catch (Exception e) {
            LOGGER.debug("Could not list history for baseline selection", e);
        }
        if (candidates.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString("crimsoncaptcha.panel.baseline.none"),
                    Constant.messages.getString("crimsoncaptcha.panel.baseline.pick"),
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JList<BaselineCandidate> list = new JList<>(candidates.toArray(new BaselineCandidate[0]));
        list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        list.setSelectedIndex(0);
        JScrollPane scroll = new JScrollPane(list);
        scroll.setPreferredSize(new java.awt.Dimension(720, 260));
        int result =
                JOptionPane.showConfirmDialog(
                        this,
                        scroll,
                        Constant.messages.getString("crimsoncaptcha.panel.baseline.pick"),
                        JOptionPane.OK_CANCEL_OPTION,
                        JOptionPane.PLAIN_MESSAGE);
        if (result == JOptionPane.OK_OPTION) {
            BaselineCandidate chosen = list.getSelectedValue();
            if (chosen != null) {
                extension.setHappyBaseline(chosen.message);
            }
        }
    }

    private void showBaselineHistory() {
        FormControlRecord record = selectedRecord();
        if (record == null || record.getBaselineHistory().isEmpty()) {
            return;
        }
        StringBuilder sb = new StringBuilder();
        int index = 1;
        for (com.crimsonwall.crimsoncaptcha.catalog.BaselineSnapshot snap :
                record.getBaselineHistory()) {
            sb.append(index++)
                    .append(". ")
                    .append(snap.getSource())
                    .append("  ")
                    .append(TIME_FMT.format(Instant.ofEpochMilli(snap.getCapturedAt())))
                    .append("  HTTP ")
                    .append(snap.getStatusClass())
                    .append("xx  redirect=")
                    .append(snap.getRedirect())
                    .append("  historyId=")
                    .append(snap.getHistoryId())
                    .append("  type=")
                    .append(snap.getContentType())
                    .append("  hash=")
                    .append(
                            snap.getBodyHash().isEmpty()
                                    ? "-"
                                    : snap.getBodyHash().substring(0, Math.min(12, snap.getBodyHash().length())))
                    .append(snap.hasChallengeMarkers() ? "  [challenge markers]" : "")
                    .append('\n');
        }
        JTextArea area = textArea();
        area.setText(sb.toString());
        area.setCaretPosition(0);
        JScrollPane scroll = new JScrollPane(area);
        scroll.setPreferredSize(new java.awt.Dimension(720, 220));
        JOptionPane.showMessageDialog(
                this,
                scroll,
                Constant.messages.getString("crimsoncaptcha.panel.baseline.history"),
                JOptionPane.PLAIN_MESSAGE);
    }

    private void runSelected() {
        if (isTestingRunning()) {
            statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.alreadyrunning"));
            return;
        }
        List<FormControlRecord> records = selectedRecords();
        if (records.isEmpty()) {
            statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.selectfirst"));
            return;
        }
        // Single-control runs are an explicit direct action (button, double-click, F5):
        // run immediately; multi-control selections confirm the request budget.
        if (records.size() == 1) {
            runTests(records);
            return;
        }
        if (confirmRun(
                Constant.messages.getString("crimsoncaptcha.panel.testselected.scope"), records)) {
            runTests(records);
        }
    }

    private void runFailures() {
        if (isTestingRunning()) {
            statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.alreadyrunning"));
            return;
        }
        List<FormControlRecord> records = new ArrayList<>();
        for (FormControlRecord r : extension.getControlStore().all()) {
            if (!r.getFindings().isEmpty()) {
                records.add(r);
            }
        }
        if (records.isEmpty()) {
            statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.nofindings"));
            return;
        }
        if (confirmRun(
                Constant.messages.getString("crimsoncaptcha.panel.retestfindings.scope"), records)) {
            runTests(records);
        }
    }

    private void runHost() {
        if (isTestingRunning()) {
            statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.alreadyrunning"));
            return;
        }
        FormControlRecord record = selectedRecord();
        if (record == null) {
            statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.selectfirst"));
            return;
        }
        List<FormControlRecord> records = extension.getControlStore().byHost(record.getHost());
        if (confirmRun(Constant.messages.getString("crimsoncaptcha.panel.testhost.scope", record.getHost()), records)) {
            runTests(records);
        }
    }

    private void runAll() {
        if (isTestingRunning()) {
            statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.alreadyrunning"));
            return;
        }
        List<FormControlRecord> records = extension.getControlStore().all();
        if (records.isEmpty()) {
            statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.empty"));
            return;
        }
        if (confirmRun(Constant.messages.getString("crimsoncaptcha.panel.testall.scope"), records)) {
            runTests(records);
        }
    }

    private void runInScope() {
        if (isTestingRunning()) {
            statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.alreadyrunning"));
            return;
        }
        List<FormControlRecord> records = new ArrayList<>();
        for (FormControlRecord r : extension.getControlStore().all()) {
            if (inScopeUrl(r.getActionUrl())) {
                records.add(r);
            }
        }
        if (records.isEmpty()) {
            statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.noinscope"));
            return;
        }
        if (confirmRun(Constant.messages.getString("crimsoncaptcha.panel.testinscope.scope"), records)) {
            runTests(records, true);
        }
    }

    private static boolean inScopeUrl(String url) {
        try {
            if (Control.getSingleton() == null) {
                return true;
            }
            return Model.getSingleton().getSession().isInScope(url);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private boolean confirmRun(String scopeLabel, List<FormControlRecord> records) {
        if (records.isEmpty()) {
            return false;
        }
        int maxRequests = records.size() * extension.getCaptchaConfig().getMaxRequestsPerAction();
        int answer =
                JOptionPane.showConfirmDialog(
                        this,
                        Constant.messages.getString(
                                "crimsoncaptcha.panel.confirm", records.size(), maxRequests, scopeLabel),
                        Constant.messages.getString("crimsoncaptcha.panel.title"),
                        JOptionPane.OK_CANCEL_OPTION,
                        JOptionPane.QUESTION_MESSAGE);
        return answer == JOptionPane.OK_OPTION;
    }

    /** Runs the enforcement tests against the given records through the shared testing service. */
    public void runTests(List<FormControlRecord> records) {
        runTests(records, false);
    }

    private void runTests(List<FormControlRecord> records, boolean requireScope) {
        if (records.isEmpty()) {
            return;
        }
        TestingService service = extension.getTestingService();
        if (service.isRunning()) {
            statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.alreadyrunning"));
            return;
        }
        final EnumSet<TestType> selectedTests = currentTests();
        final int total = records.size();
        setButtonsEnabled(false);
        resultBanner.setVisible(false);
        progressBar.setMaximum(total);
        progressBar.setValue(0);
        progressBar.setString("0 / " + total);
        progressBar.setVisible(true);
        statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.starting"));
        summaryArea.setText("");
        requestArea.setText("");
        responseArea.setText("");
        diffArea.setText("");

        final List<TestOutcome> live = Collections.synchronizedList(new ArrayList<>());
        TestingService.BatchListener listener =
                new TestingService.BatchListener() {
                    @Override
                    public void onProgress(int index, int totalRecords, FormControlRecord record) {
                        synchronized (live) {
                            live.clear();
                        }
                        SwingUtilities.invokeLater(
                                () -> {
                                    statusLabel.setText(
                                            Constant.messages.getString(
                                                    "crimsoncaptcha.panel.progress",
                                                    index,
                                                    totalRecords));
                                    progressBar.setValue(index - 1);
                                    progressBar.setString((index - 1) + " / " + totalRecords);
                                });
                    }

                    @Override
                    public void onOutcome(FormControlRecord record, TestOutcome outcome) {
                        live.add(outcome);
                        publishLive(live);
                    }

                    @Override
                    public void onOutcomeReplaced(
                            FormControlRecord record,
                            TestOutcome oldOutcome,
                            TestOutcome newOutcome) {
                        synchronized (live) {
                            int i = live.indexOf(oldOutcome);
                            if (i >= 0) {
                                live.set(i, newOutcome);
                            } else {
                                live.add(newOutcome);
                            }
                        }
                        publishLive(live);
                    }

                    @Override
                    public void onRecordFinished(FormControlRecord record, TestRunResult result) {
                        final TestRunResult finished = result;
                        SwingUtilities.invokeLater(
                                () -> {
                                    outcomeModel.setOutcomes(
                                            new ArrayList<>(finished.getOutcomes()));
                                    catalogModel.fireTableDataChanged();
                                });
                    }

                    @Override
                    public void onFinished(TestingService.RunSummary summary) {
                        SwingUtilities.invokeLater(
                                () -> {
                                    statusLabel.setText(
                                            Constant.messages.getString(
                                                    summary.isCancelled()
                                                            ? "crimsoncaptcha.panel.cancelled"
                                                            : "crimsoncaptcha.panel.done",
                                                    summary.getRecordsCompleted(),
                                                    summary.getRequestsSent()));
                                    progressBar.setVisible(false);
                                    setButtonsEnabled(true);
                                    reloadCatalog();
                                    updateResultBanner(
                                            summary.getRequestsSent(),
                                            summary.getTotalFindings(),
                                            summary.getHigh(),
                                            summary.getMedium(),
                                            summary.getLow(),
                                            summary.getNewFindings(),
                                            summary.getResolvedFindings());
                                    extension.saveSessionStateSoon();
                                    // A dry run is not stored. Keep its planned lines.
                                    if (!summary.isDryRun()) {
                                        showSelectedRecordOutcomes();
                                    }
                                });
                    }
                };

        RunPolicy policy =
                panelPolicy(extension.getCaptchaConfig(), requireScope, dryRunBox.isSelected());
        boolean started =
                service.startBatch(records, selectedTests, policy, listener);
        if (!started) {
            progressBar.setVisible(false);
            setButtonsEnabled(true);
            statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.alreadyrunning"));
        }
    }

    // The scope option of the user stays on. The panel can only add the requirement.
    static RunPolicy panelPolicy(CaptchaConfig config, boolean requireScope, boolean dryRun) {
        return RunPolicy.fromConfig(config).orRequireScope(requireScope).withDryRun(dryRun);
    }

    private void updateResultBanner(
            int requests,
            int total,
            int high,
            int medium,
            int low,
            int newFindings,
            int resolvedFindings) {
        if (requests <= 0) {
            resultBanner.setVisible(false);
            return;
        }
        if (total > 0) {
            resultLabel.setText(
                    Constant.messages.getString(
                            "crimsoncaptcha.panel.result.findings",
                            total,
                            high,
                            medium,
                            low,
                            requests,
                            newFindings,
                            resolvedFindings));
            viewAlertsButton.setVisible(true);
        } else {
            resultLabel.setText(
                    Constant.messages.getString("crimsoncaptcha.panel.result.nofindings", requests));
            viewAlertsButton.setVisible(false);
        }
        resultBanner.setVisible(true);
    }

    private void publishLive(List<TestOutcome> live) {
        final List<TestOutcome> copy;
        synchronized (live) {
            copy = new ArrayList<>(live);
        }
        SwingUtilities.invokeLater(() -> outcomeModel.setOutcomes(copy));
    }

    private void clearAll() {
        if (isTestingRunning()) {
            statusLabel.setText(Constant.messages.getString("crimsoncaptcha.panel.alreadyrunning"));
            return;
        }
        extension.getTestingService().clearResults();
        extension.getTokenStore().clear();
        extension.getAlertHelper().clearDedup();
        extension.getControlStore().clear();
        outcomeModel.setOutcomes(List.of());
        clearDetail();
        filterField.setText("");
        onlyFindingsBox.setSelected(false);
        progressBar.setValue(0);
        statusLabel.setText(" ");
        if (resultBanner != null) {
            resultBanner.setVisible(false);
        }
        reloadCatalog();
        extension.saveSessionStateSoon();
    }

    /** Snapshot of stored results for session persistence. */
    public Map<String, TestRunResult> snapshotResults() {
        return extension.getTestingService().snapshotResults();
    }

    /** Restores previously persisted outcomes for the current session. */
    public void restoreResults(Map<String, TestRunResult> restored) {
        Runnable update =
                () -> {
                    extension.getTestingService().restoreResults(restored);
                    reloadCatalog();
                    showSelectedRecordOutcomes();
                };
        if (SwingUtilities.isEventDispatchThread()) {
            update.run();
        } else {
            SwingUtilities.invokeLater(update);
        }
    }

    /** Clears panel state when the ZAP session changes. */
    public void sessionReset() {
        Runnable reset =
                () -> {
                    extension.getTestingService().cancel();
                    extension.getTestingService().clearResults();
                    outcomeModel.setOutcomes(List.of());
                    clearDetail();
                    progressBar.setVisible(false);
                    progressBar.setValue(0);
                    statusLabel.setText(" ");
                    reloadCatalog();
                };
        if (SwingUtilities.isEventDispatchThread()) {
            reset.run();
        } else {
            SwingUtilities.invokeLater(reset);
        }
    }

    private void setButtonsEnabled(boolean enabled) {
        testSelectedButton.setEnabled(enabled);
        testHostButton.setEnabled(enabled);
        testAllButton.setEnabled(enabled);
        testInScopeButton.setEnabled(enabled);
        clearButton.setEnabled(enabled);
        exportButton.setEnabled(enabled);
        dryRunBox.setEnabled(enabled);
        stopButton.setEnabled(!enabled);
    }

    private void clearDetail() {
        summaryArea.setText("");
        requestArea.setText("");
        responseArea.setText("");
        diffArea.setText("");
    }

    private void showOutcomeDetail() {
        int viewRow = outcomeTable.getSelectedRow();
        if (viewRow < 0) {
            clearDetail();
            return;
        }
        int modelRow = outcomeTable.convertRowIndexToModel(viewRow);
        TestOutcome outcome = outcomeModel.outcomeAt(modelRow);
        if (outcome == null) {
            clearDetail();
            return;
        }
        StringBuilder sb = new StringBuilder();
        sb.append(Constant.messages.getString("crimsoncaptcha.panel.detail.test"))
                .append(": ")
                .append(testLabel(outcome.getTestType()))
                .append(" (")
                .append(outcome.getLabel())
                .append(")\n");
        if (outcome.isSkipped()) {
            sb.append(Constant.messages.getString("crimsoncaptcha.panel.detail.skipped"))
                    .append(": ")
                    .append(outcome.getSkipReason())
                    .append("\n");
            summaryArea.setText(sb.toString());
            summaryArea.setCaretPosition(0);
            requestArea.setText("");
            responseArea.setText("");
            diffArea.setText("");
            return;
        }
        sb.append(outcome.getRequestSummary()).append('\n');
        sb.append(outcome.getResponseSummary()).append('\n');
        sb.append(Constant.messages.getString("crimsoncaptcha.panel.detail.verdict"))
                .append(": ")
                .append(verdictLabel(outcome.getVerdict()))
                .append('\n');
        if (outcome.getFinding() != null) {
            sb.append(Constant.messages.getString("crimsoncaptcha.panel.detail.finding"))
                    .append(": ")
                    .append(findingLabel(outcome.getFinding()))
                    .append('\n');
        }
        if (!outcome.getNote().isEmpty()) {
            sb.append(Constant.messages.getString("crimsoncaptcha.panel.detail.note"))
                    .append(": ")
                    .append(outcome.getNote())
                    .append('\n');
        }
        summaryArea.setText(sb.toString());
        summaryArea.setCaretPosition(0);

        requestArea.setText(
                outcome.getRequestHeaders()
                        + (outcome.getRequestHeaders().isEmpty() ? "" : "\n")
                        + outcome.getRequestBodySnippet());
        requestArea.setCaretPosition(0);
        responseArea.setText(
                outcome.getResponseHeaders()
                        + (outcome.getResponseHeaders().isEmpty() ? "" : "\n")
                        + outcome.getResponseBodySnippet());
        responseArea.setCaretPosition(0);

        StringBuilder diff = new StringBuilder();
        if (outcome.getTestType() == TestType.TOKEN_ABSENT) {
            diff.append(Constant.messages.getString("crimsoncaptcha.panel.detail.baseline"));
        } else {
            diff.append("--- ")
                    .append(Constant.messages.getString("crimsoncaptcha.panel.detail.diff"))
                    .append(" (baseline -> probe response) ---\n");
            String baseline = baselineBodyOf(outcome);
            diff.append(TextDiffUtil.diff(baseline, outcome.getResponseBodySnippet(), 60));
        }
        diffArea.setText(diff.toString());
        diffArea.setCaretPosition(0);
    }

    /** The absent-token (or instant plain-replay) response body of the displayed run is the diff baseline. */
    private String baselineBodyOf(TestOutcome outcome) {
        for (TestOutcome o : outcomeModel.currentOutcomes()) {
            if (o.getTestType() == TestType.TOKEN_ABSENT
                    && !o.isSkipped()
                    && !o.getResponseBodySnippet().isEmpty()) {
                return o.getResponseBodySnippet();
            }
        }
        return "";
    }

    private static String testLabel(TestType type) {
        return Constant.messages.getString("crimsoncaptcha.test." + type.keySuffix());
    }

    private static String verdictLabel(Verdict verdict) {
        if (verdict == null) {
            return "";
        }
        return Constant.messages.getString(
                "crimsoncaptcha.verdict." + verdict.name().toLowerCase(Locale.ROOT).replace('_', '-'));
    }

    private static String findingLabel(FindingType finding) {
        return Constant.messages.getString("crimsoncaptcha.finding." + finding.keySuffix() + ".name");
    }

    private void exportJson() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(Constant.messages.getString("crimsoncaptcha.panel.export.dialog"));
        if (lastExportDir != null) {
            chooser.setCurrentDirectory(lastExportDir);
        }
        chooser.setSelectedFile(
                new File(
                        chooser.getCurrentDirectory(),
                        "crimsoncaptcha-export-"
                                + DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss")
                                        .format(LocalDateTime.now())
                                + ".json"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        if (!file.getName().toLowerCase(Locale.ROOT).endsWith(".json")) {
            file = new File(file.getParentFile(), file.getName() + ".json");
        }
        if (file.exists()) {
            int overwrite =
                    JOptionPane.showConfirmDialog(
                            this,
                            Constant.messages.getString(
                                    "crimsoncaptcha.panel.export.overwrite", file.getName()),
                            Constant.messages.getString("crimsoncaptcha.panel.export.dialog"),
                            JOptionPane.YES_NO_OPTION,
                            JOptionPane.WARNING_MESSAGE);
            if (overwrite != JOptionPane.YES_OPTION) {
                return;
            }
        }
        lastExportDir = file.getParentFile();
        try {
            String json =
                    EvidenceExporter.toJson(
                            extension.getControlStore().all(),
                            extension.getTestingService().snapshotResults(),
                            extension.getTokenStore(),
                            extension.getCaptchaConfig());
            Files.writeString(file.toPath(), json, StandardCharsets.UTF_8);
            statusLabel.setText(
                    Constant.messages.getString("crimsoncaptcha.panel.export.done", file.getAbsolutePath()));
        } catch (Exception e) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString("crimsoncaptcha.panel.export.failed", e.getMessage()),
                    Constant.messages.getString("crimsoncaptcha.panel.export.dialog"),
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    private static File lastExportDir;

    // --- renderers -----------------------------------------------------------

    private static Color riskColorForFindings(String text) {
        if (text == null || text.isBlank() || "-".equals(text)) {
            return null;
        }
        Color highest = null;
        for (FindingType type : FindingType.values()) {
            if (text.contains(findingLabel(type))) {
                Color color = riskColorForFindingName(type.name());
                if (color == COLOR_HIGH) {
                    return COLOR_HIGH;
                }
                if (color != null && highest == null) {
                    highest = color;
                }
            }
        }
        return highest;
    }

    private static Color riskColorForFindingName(String name) {
        if (name == null || "-".equals(name)) {
            return null;
        }
        try {
            return switch (FindingType.valueOf(name)) {
                case CLIENT_ONLY_ENFORCEMENT, VERIFICATION_GAP, VERB_GUARD_GAP, TOKEN_FAMILY_GAP -> COLOR_HIGH;
                case TOKEN_REUSE_ACCEPTED, CONTEXT_BINDING_GAP, STALE_TOKEN_ACCEPTED, BRANCH_GAP, TEST_KEY, CROSS_SESSION_TOKEN_ACCEPTED -> COLOR_MEDIUM;
                case DECORATIVE_HONEYPOT, DECORATIVE_TIME_TRAP -> COLOR_LOW;
            };
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private final class CatalogFindingsRenderer extends DefaultTableCellRenderer {
        private static final long serialVersionUID = 1L;

        // Cell text comes from scanned pages. Swing must not read it as HTML.
        {
            putClientProperty("html.disable", Boolean.TRUE);
        }

        @Override
        public Component getTableCellRendererComponent(
                JTable table, Object value, boolean isSelected, boolean hasFocus, int row, int column) {
            Component c =
                    super.getTableCellRendererComponent(
                            table, value, isSelected, hasFocus, row, column);
            int modelColumn = table.convertColumnIndexToModel(column);
            c.setFont(table.getFont());
            if (!isSelected) {
                c.setForeground(table.getForeground());
            }
            String text = value == null ? "" : value.toString();
            if (c instanceof javax.swing.JComponent) {
                ((javax.swing.JComponent) c)
                        .setToolTipText(
                                modelColumn == 1
                                                || modelColumn == 5
                                                || modelColumn == 6
                                                || modelColumn == 10
                                        ? (text.isEmpty() ? null : text)
                                        : null);
            }
            if (modelColumn == 10) {
                Color color = riskColorForFindings(text);
                if (color != null) {
                    c.setFont(table.getFont().deriveFont(Font.BOLD));
                    if (!isSelected) {
                        c.setForeground(color);
                    }
                }
            }
            return c;
        }
    }

    private final class OutcomeRenderer extends DefaultTableCellRenderer {
        private static final long serialVersionUID = 1L;

        // Cell text comes from scanned pages. Swing must not read it as HTML.
        {
            putClientProperty("html.disable", Boolean.TRUE);
        }

        @Override
        public Component getTableCellRendererComponent(
                JTable table, Object value, boolean isSelected, boolean hasFocus, int row, int column) {
            Component c =
                    super.getTableCellRendererComponent(
                            table, value, isSelected, hasFocus, row, column);
            int modelColumn = table.convertColumnIndexToModel(column);
            c.setFont(table.getFont());
            if (!isSelected) {
                c.setForeground(table.getForeground());
            }
            String text = value == null ? "" : value.toString();
            if (modelColumn == 2) {
                // Verdict column
                Color color = null;
                for (Verdict v : Verdict.values()) {
                    if (verdictLabel(v).equals(text)) {
                        switch (v) {
                            case MATCHES_HAPPY -> color = COLOR_HIGH;
                            case MATCHES_BLOCKED -> color = COLOR_GOOD;
                            case POSSIBLE_BYPASS -> color = COLOR_MEDIUM;
                            default -> color = COLOR_MUTED;
                        }
                        break;
                    }
                }
                if (color != null) {
                    if (!isSelected) {
                        c.setForeground(color);
                    }
                    if (color == COLOR_HIGH) {
                        c.setFont(table.getFont().deriveFont(Font.BOLD));
                    }
                }
            } else if (modelColumn == 3) {
                Color color = riskColorForFindingName(text);
                if (color != null) {
                    c.setFont(table.getFont().deriveFont(Font.BOLD));
                    if (!isSelected) {
                        c.setForeground(color);
                    }
                }
            }
            return c;
        }
    }

    // --- table models --------------------------------------------------------

    private final class CatalogTableModel extends AbstractTableModel {

        private static final long serialVersionUID = 1L;

        private final String[] columns = {
            Constant.messages.getString("crimsoncaptcha.panel.col.host"),
            Constant.messages.getString("crimsoncaptcha.panel.col.action"),
            Constant.messages.getString("crimsoncaptcha.panel.col.method"),
            Constant.messages.getString("crimsoncaptcha.panel.col.family"),
            Constant.messages.getString("crimsoncaptcha.panel.col.vendor"),
            Constant.messages.getString("crimsoncaptcha.panel.col.tokenfield"),
            Constant.messages.getString("crimsoncaptcha.panel.col.sitekey"),
            Constant.messages.getString("crimsoncaptcha.panel.col.tokens"),
            Constant.messages.getString("crimsoncaptcha.panel.col.baseline"),
            Constant.messages.getString("crimsoncaptcha.panel.col.lasttested"),
            Constant.messages.getString("crimsoncaptcha.panel.col.findings")
        };

        private List<FormControlRecord> allRecords = List.of();
        private List<FormControlRecord> rows = List.of();
        private String filter = "";
        private boolean onlyFindings;
        private String hostFilter = "";

        void setAllRecords(List<FormControlRecord> records) {
            this.allRecords = new ArrayList<>(records);
            applyFilterToRows();
            fireTableDataChanged();
        }

        void setFilter(String text, boolean onlyFindings, String host) {
            this.filter = text == null ? "" : text.trim().toLowerCase(Locale.ROOT);
            this.onlyFindings = onlyFindings;
            String all = Constant.messages.getString("crimsoncaptcha.panel.hostfilter.all");
            this.hostFilter = host == null || host.equals(all) ? "" : host;
            applyFilterToRows();
            fireTableDataChanged();
        }

        private void applyFilterToRows() {
            if (filter.isEmpty() && !onlyFindings && hostFilter.isEmpty()) {
                rows = allRecords;
                return;
            }
            List<FormControlRecord> out = new ArrayList<>();
            for (FormControlRecord r : allRecords) {
                if (onlyFindings && r.getFindings().isEmpty()) {
                    continue;
                }
                if (!hostFilter.isEmpty()
                        && (r.getHost() == null || !r.getHost().equalsIgnoreCase(hostFilter))) {
                    continue;
                }
                if (filter.isEmpty() || matches(r, filter)) {
                    out.add(r);
                }
            }
            rows = out;
        }

        private boolean matches(FormControlRecord r, String q) {
            String haystack =
                    String.join(
                                    " ",
                                    nullToEmpty(r.getHost()),
                                    nullToEmpty(r.getActionUrl()),
                                    nullToEmpty(r.getMethod()),
                                    r.getFamily() == null ? "" : r.getFamily().getDisplay(),
                                    nullToEmpty(r.getVendorName()),
                                    nullToEmpty(r.getTokenField()),
                                    nullToEmpty(r.getTokenHeader()),
                                    nullToEmpty(r.getTokenCookie()),
                                    r.getHappyFingerprint() != null ? "baseline ready" : "no baseline",
                                    String.join(",", r.getFindings()))
                            .toLowerCase(Locale.ROOT);
            return haystack.contains(q);
        }

        private String nullToEmpty(String s) {
            return s == null ? "" : s;
        }

        int allCount() {
            return allRecords.size();
        }

        int indexOfKey(String key) {
            for (int i = 0; i < rows.size(); i++) {
                if (rows.get(i).getKey().equals(key)) {
                    return i;
                }
            }
            return -1;
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return columns.length;
        }

        @Override
        public String getColumnName(int column) {
            return columns[column];
        }

        @Override
        public Class<?> getColumnClass(int columnIndex) {
            return columnIndex == 7 ? Integer.class : String.class;
        }

        FormControlRecord recordAt(int modelRow) {
            return modelRow >= 0 && modelRow < rows.size() ? rows.get(modelRow) : null;
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            FormControlRecord record = recordAt(rowIndex);
            if (record == null) {
                return "";
            }
            switch (columnIndex) {
                case 0:
                    return record.getHost();
                case 1:
                    return record.getActionUrl();
                case 2:
                    return record.getMethod();
                case 3:
                    return record.getFamily() == null ? "-" : record.getFamily().getDisplay();
                case 4:
                    return record.getVendorName();
                case 5:
                    String carrier = tokenCarrierText(record);
                    return carrier.isEmpty() ? "-" : carrier;
                case 6:
                    return record.getSiteKey() == null ? "-" : record.getSiteKey();
                case 7:
                    return extension.getTokenStore().countFor(record.getKey());
                case 8:
                    return record.getHappyFingerprint() != null
                            ? Constant.messages.getString("crimsoncaptcha.panel.baseline.yes")
                            : Constant.messages.getString("crimsoncaptcha.panel.baseline.no");
                case 9:
                    return record.getLastTested() == 0
                            ? "-"
                            : TIME_FMT.format(Instant.ofEpochMilli(record.getLastTested()));
                case 10:
                    return record.getFindings().isEmpty()
                            ? "-"
                            : friendlyFindings(record);
                default:
                    return "";
            }
        }
    }

    private static String tokenCarrierText(FormControlRecord record) {
        if (record.getTokenField() != null) {
            return record.getTokenField();
        }
        if (record.getTokenHeader() != null) {
            return "header: " + record.getTokenHeader();
        }
        if (record.getTokenCookie() != null) {
            return "cookie: " + record.getTokenCookie();
        }
        return "";
    }

    private static String friendlyFindings(FormControlRecord record) {
        List<String> labels = new ArrayList<>();
        for (String name : record.getFindings()) {
            try {
                labels.add(findingLabel(FindingType.valueOf(name)));
            } catch (IllegalArgumentException e) {
                labels.add(name);
            }
        }
        Collections.sort(labels);
        return String.join(", ", labels);
    }

    private static final class OutcomeTableModel extends AbstractTableModel {

        private static final long serialVersionUID = 1L;

        private final String[] columns = {
            Constant.messages.getString("crimsoncaptcha.panel.col.outcome.test"),
            Constant.messages.getString("crimsoncaptcha.panel.col.outcome.probe"),
            Constant.messages.getString("crimsoncaptcha.panel.col.outcome.verdict"),
            Constant.messages.getString("crimsoncaptcha.panel.col.outcome.finding"),
            Constant.messages.getString("crimsoncaptcha.panel.col.outcome.response")
        };

        private List<TestOutcome> outcomes = List.of();

        void setOutcomes(List<TestOutcome> outcomes) {
            this.outcomes = outcomes == null ? List.of() : new ArrayList<>(outcomes);
            fireTableDataChanged();
        }

        TestOutcome outcomeAt(int modelRow) {
            return modelRow >= 0 && modelRow < outcomes.size() ? outcomes.get(modelRow) : null;
        }

        List<TestOutcome> currentOutcomes() {
            return outcomes;
        }

        @Override
        public int getRowCount() {
            return outcomes.size();
        }

        @Override
        public int getColumnCount() {
            return columns.length;
        }

        @Override
        public String getColumnName(int column) {
            return columns[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            TestOutcome o = outcomes.get(rowIndex);
            switch (columnIndex) {
                case 0:
                    return testLabel(o.getTestType());
                case 1:
                    return o.isSkipped() ? "" : o.getLabel();
                case 2:
                    return o.isSkipped()
                            ? Constant.messages.getString("crimsoncaptcha.panel.skipped")
                            : verdictLabel(o.getVerdict());
                case 3:
                    return o.getFinding() == null ? "-" : findingLabel(o.getFinding());
                case 4:
                    return o.isSkipped() ? o.getSkipReason() : o.getResponseSummary();
                default:
                    return "";
            }
        }
    }

    /** Stops panel resources (panel disposal / extension unload). */
    public void cleanup() {
        try {
            com.crimsonwall.crimsoncaptcha.config.CaptchaConfig cfg = extension.getCaptchaConfig();
            cfg.setUiFilter(filterField.getText());
            cfg.setUiOnlyFindings(onlyFindingsBox.isSelected());
            cfg.setUiPreset(currentPreset().name());
            cfg.setUiColumnWidths(captureColumnWidths());
            cfg.save();
        } catch (RuntimeException e) {
            LOGGER.debug("Could not persist panel UI state", e);
        }
        if (catalogRefreshTimer != null) {
            catalogRefreshTimer.stop();
        }
        extension.getControlStore().removeListener(storeListener);
    }
}
