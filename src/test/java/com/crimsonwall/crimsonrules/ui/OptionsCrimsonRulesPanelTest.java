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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonrules.config.CrimsonRulesConfig;
import com.crimsonwall.crimsonrules.config.CrimsonRulesParam;
import java.awt.Component;
import java.awt.Container;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.PropertyResourceBundle;
import javax.swing.JCheckBox;
import javax.swing.JTextArea;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.OptionsParam;
import org.zaproxy.zap.utils.I18N;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Builds the options page without a window and uses it as ZAP does. */
class OptionsCrimsonRulesPanelTest {

    private static I18N previous;

    // Loads the message texts of the add-on.
    @BeforeAll
    static void loadMessages() throws Exception {
        previous = Constant.messages;
        I18N messages = new I18N(Locale.ENGLISH);
        try (InputStream in =
                OptionsCrimsonRulesPanelTest.class.getResourceAsStream(
                        "/com/crimsonwall/crimsonrules/resources/Messages.properties")) {
            messages.addMessageBundle(
                    "crimsonrules",
                    new PropertyResourceBundle(new InputStreamReader(in, StandardCharsets.UTF_8)));
        }
        Constant.messages = messages;
    }

    // Puts back the earlier messages.
    @AfterAll
    static void restoreMessages() {
        Constant.messages = previous;
    }

    // Finds all components of one type.
    private static <T> List<T> find(Container root, Class<T> type) {
        List<T> found = new ArrayList<>();
        for (Component child : root.getComponents()) {
            if (type.isInstance(child)) {
                found.add(type.cast(child));
            }
            if (child instanceof Container container) {
                found.addAll(find(container, type));
            }
        }
        return found;
    }

    @Test
    void okButtonSavesThroughTheZapOptionsObject() {
        CrimsonRulesParam param = new CrimsonRulesParam();
        OptionsParam options = new OptionsParam();
        options.addParamSet(param);
        // Load after the add. The add replaces the configuration of the set.
        param.load(new ZapXmlConfiguration());
        boolean before = CrimsonRulesConfig.ALLOW_INTRUSIVE.get();
        try {
            param.setAllowIntrusive(true);
            OptionsCrimsonRulesPanel panel = new OptionsCrimsonRulesPanel();
            panel.initParam(options);
            JCheckBox intrusive = find(panel, JCheckBox.class).get(0);
            assertTrue(intrusive.isSelected());
            intrusive.setSelected(false);
            panel.validateParam(options);
            panel.saveParam(options);
            assertEquals(false, options.getParamSet(CrimsonRulesParam.class).isAllowIntrusive());
        } finally {
            CrimsonRulesConfig.ALLOW_INTRUSIVE.set(before);
        }
    }

    @Test
    void pageFitsIn600PixelsAndLongTextsWrap() {
        OptionsCrimsonRulesPanel panel = new OptionsCrimsonRulesPanel();
        assertTrue(
                panel.getPreferredSize().width <= 600,
                "width " + panel.getPreferredSize().width);
        List<JTextArea> texts = find(panel, JTextArea.class);
        assertEquals(2, texts.size());
        for (JTextArea text : texts) {
            assertTrue(text.getLineWrap());
            int line = text.getFontMetrics(text.getFont()).getHeight();
            assertTrue(text.getPreferredSize().height >= 2 * line, "text must use two lines");
        }
    }
}
