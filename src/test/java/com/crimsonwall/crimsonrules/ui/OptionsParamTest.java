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

import com.crimsonwall.crimsonrules.config.CrimsonRulesParam;
import java.nio.file.Path;
import java.util.Locale;
import java.util.ResourceBundle;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.OptionsParam;
import org.zaproxy.zap.utils.I18N;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** ZAP gives each options page the full option set, not the part of one add-on. */
class OptionsParamTest {

    @TempDir static Path home;

    @Test
    void theOptionsPageReadsAndWritesThePartOfTheFullSet() {
        Constant.setZapHome(home.toString());
        Constant.messages = new I18N(Locale.ENGLISH);
        Constant.messages.addMessageBundle(
                "crimsonrules",
                ResourceBundle.getBundle(
                        "com.crimsonwall.crimsonrules.resources.Messages", Locale.ENGLISH));
        CrimsonRulesParam param = new CrimsonRulesParam();
        OptionsParam options = new OptionsParam();
        options.addParamSet(param);
        // The call above gives no configuration. Load one after it.
        param.load(new ZapXmlConfiguration());
        OptionsCrimsonRulesPanel panel = new OptionsCrimsonRulesPanel();
        param.setThirdPartyBucketAllowlist("crimsonwall.com");
        panel.initParam(options);
        param.setThirdPartyBucketAllowlist("");
        panel.saveParam(options);
        assertEquals("crimsonwall.com", param.getThirdPartyBucketAllowlist());
    }
}
