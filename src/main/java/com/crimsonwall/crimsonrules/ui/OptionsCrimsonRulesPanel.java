/*
 * CrimsonRules - Additional Active Scan Rules for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026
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
package com.crimsonwall.crimsonrules.ui;

import com.crimsonwall.crimsonrules.config.CrimsonRulesParam;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import javax.swing.BorderFactory;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JSpinner;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.UIManager;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.OptionsParam;
import org.parosproxy.paros.view.AbstractParamPanel;

/** ZAP Options panel for CrimsonRules opt-in switches and third-party bucket allow-list. */
public final class OptionsCrimsonRulesPanel extends AbstractParamPanel {

    private static final long serialVersionUID = 1L;
    private static final Logger LOGGER = LogManager.getLogger(OptionsCrimsonRulesPanel.class);

    /** Width of a wrapped text in pixels. The page must fit in 600 pixels. */
    private static final int WRAP_WIDTH = 480;

    private final JCheckBox allowIntrusive =
            new JCheckBox(Constant.messages.getString("crimsonrules.options.intrusive"));
    private final JCheckBox allowCachePoisoning =
            new JCheckBox(Constant.messages.getString("crimsonrules.options.cachepoisoning"));
    private final JCheckBox allowUploadProbes =
            new JCheckBox(Constant.messages.getString("crimsonrules.options.uploadprobes"));
    private final JCheckBox allowWebShellCanaries =
            new JCheckBox(Constant.messages.getString("crimsonrules.options.webshellcanaries"));
    private final JCheckBox allowThirdPartyBuckets =
            new JCheckBox(Constant.messages.getString("crimsonrules.options.thirdpartybuckets"));
    private final JCheckBox sharedProbeCache =
            new JCheckBox(Constant.messages.getString("crimsonrules.options.sharedcache"));
    private final JTextField bucketAllowlist = new JTextField(20);
    private final JSpinner maxRequestsPerHost = new JSpinner(new SpinnerNumberModel(400, 0, 5000, 50));

    public OptionsCrimsonRulesPanel() {
        setName(Constant.messages.getString("crimsonrules.options.title"));
        setLayout(new BorderLayout());

        JPanel content = new JPanel(new GridBagLayout());
        content.setBorder(
                BorderFactory.createTitledBorder(
                        Constant.messages.getString("crimsonrules.options.safety")));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 6, 4, 6);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1.0;
        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.gridwidth = 2;
        content.add(wrapped("crimsonrules.options.intro"), gbc);
        gbc.gridy++;
        content.add(allowIntrusive, gbc);
        gbc.gridy++;
        content.add(allowCachePoisoning, gbc);
        gbc.gridy++;
        content.add(allowUploadProbes, gbc);
        gbc.gridy++;
        content.add(allowWebShellCanaries, gbc);
        gbc.gridy++;
        content.add(allowThirdPartyBuckets, gbc);
        gbc.gridy++;
        gbc.gridwidth = 1;
        content.add(
                new JLabel(Constant.messages.getString("crimsonrules.options.allowlist.label")), gbc);
        gbc.gridx = 1;
        content.add(bucketAllowlist, gbc);
        gbc.gridx = 0;
        gbc.gridy++;
        gbc.gridwidth = 1;
        content.add(
                new JLabel(Constant.messages.getString("crimsonrules.options.maxrequests.label")),
                gbc);
        gbc.gridx = 1;
        content.add(maxRequestsPerHost, gbc);
        gbc.gridx = 0;
        gbc.gridy++;
        gbc.gridwidth = 2;
        content.add(sharedProbeCache, gbc);
        gbc.gridy++;
        content.add(wrapped("crimsonrules.options.footer"), gbc);

        add(content, BorderLayout.NORTH);
    }

    // ZAP shows HTML as plain text in a label. So a text area wraps the long texts.
    private static JTextArea wrapped(String key) {
        JTextArea text = new JTextArea(Constant.messages.getString(key));
        text.setLineWrap(true);
        text.setWrapStyleWord(true);
        text.setEditable(false);
        text.setFocusable(false);
        text.setOpaque(false);
        text.setFont(UIManager.getFont("Label.font"));
        // Set a width first. Then the preferred height includes all wrapped lines.
        text.setSize(WRAP_WIDTH, Short.MAX_VALUE);
        text.setPreferredSize(new Dimension(WRAP_WIDTH, text.getPreferredSize().height));
        return text;
    }

    // ZAP gives the full options object to each panel.
    private static CrimsonRulesParam paramFrom(Object options) {
        return ((OptionsParam) options).getParamSet(CrimsonRulesParam.class);
    }

    @Override
    public void initParam(Object obj) {
        CrimsonRulesParam param = paramFrom(obj);
        allowIntrusive.setSelected(param.isAllowIntrusive());
        allowCachePoisoning.setSelected(param.isAllowCachePoisoning());
        allowUploadProbes.setSelected(param.isAllowUploadProbes());
        allowWebShellCanaries.setSelected(param.isAllowWebShellCanaries());
        allowThirdPartyBuckets.setSelected(param.isAllowThirdPartyBuckets());
        sharedProbeCache.setSelected(param.isSharedProbeCache());
        bucketAllowlist.setText(param.getThirdPartyBucketAllowlist());
        maxRequestsPerHost.setValue(param.getMaxRequestsPerHost());
    }

    @Override
    public void validateParam(Object obj) {
        // Free-form checkboxes; host validation happens when a bucket is about to be fetched.
    }

    @Override
    public void saveParam(Object obj) {
        CrimsonRulesParam param = paramFrom(obj);
        param.setAllowIntrusive(allowIntrusive.isSelected());
        param.setAllowCachePoisoning(allowCachePoisoning.isSelected());
        param.setAllowUploadProbes(allowUploadProbes.isSelected());
        param.setAllowWebShellCanaries(allowWebShellCanaries.isSelected());
        param.setAllowThirdPartyBuckets(allowThirdPartyBuckets.isSelected());
        param.setSharedProbeCache(sharedProbeCache.isSelected());
        param.setThirdPartyBucketAllowlist(bucketAllowlist.getText());
        param.setMaxRequestsPerHost(((Number) maxRequestsPerHost.getValue()).intValue());
        LOGGER.info(
                "Crimson Rules options saved: intrusive={}, cachePoisoning={}, uploadProbes={}, "
                        + "webShellCanaries={}, thirdPartyBuckets={}, sharedCache={}, allowlist={}, maxRequestsPerHost={}",
                allowIntrusive.isSelected(),
                allowCachePoisoning.isSelected(),
                allowUploadProbes.isSelected(),
                allowWebShellCanaries.isSelected(),
                allowThirdPartyBuckets.isSelected(),
                sharedProbeCache.isSelected(),
                bucketAllowlist.getText().trim(),
                maxRequestsPerHost.getValue());
    }

    @Override
    public void reset() {
        allowIntrusive.setSelected(false);
        allowCachePoisoning.setSelected(false);
        allowUploadProbes.setSelected(false);
        allowWebShellCanaries.setSelected(false);
        allowThirdPartyBuckets.setSelected(false);
        sharedProbeCache.setSelected(true);
        bucketAllowlist.setText("");
        maxRequestsPerHost.setValue(400);
    }

    @Override
    public String getHelpIndex() {
        return "crimsonrules.options";
    }
}
