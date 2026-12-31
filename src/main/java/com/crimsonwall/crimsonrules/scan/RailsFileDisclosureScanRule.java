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
package com.crimsonwall.crimsonrules.scan;

import com.crimsonwall.crimsonrules.support.Thresholds;
import com.crimsonwall.crimsonrules.support.RailsSupport;
import com.crimsonwall.crimsonrules.support.Support;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.AbstractAppPlugin;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;

/** Active scan rule for CVE-2019-5418 Rails Accept header file disclosure. */
public class RailsFileDisclosureScanRule extends AbstractAppPlugin {

    private static final Logger LOGGER = LogManager.getLogger(RailsFileDisclosureScanRule.class);
    private static final String PREFIX = "crimsonrules.rails.";
    private static final int PLUGIN_ID = 60507;

    @Override
    public int getId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return Constant.messages.getString(PREFIX + "name");
    }

    @Override
    public String getDescription() {
        return Constant.messages.getString(PREFIX + "desc");
    }

    @Override
    public String getSolution() {
        return Constant.messages.getString(PREFIX + "soln");
    }

    @Override
    public String getReference() {
        return Constant.messages.getString(PREFIX + "refs");
    }

    @Override
    public int getCategory() {
        return Category.INJECTION;
    }

    @Override
    public int getRisk() {
        return Alert.RISK_HIGH;
    }

    @Override
    public int getCweId() {
        return 22;
    }

    @Override
    public int getWascId() {
        return 16;
    }

    @Override
    public Map<String, String> getAlertTags() {
        return Map.of("OWASP_2025_A01", "", "CVE-2019-5418", "");
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setAttack("Accept: " + RailsSupport.DISCLOSURE_ACCEPT)
                        .setEvidence("127.0.0.1 localhost")
                        .build());
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        String baselineBody = Support.body(base);
        if (baselineBody.contains("127.0.0.1")) {
            return;
        }
        HttpMessage attack = getNewMsg();
        attack.getRequestHeader().setHeader("Accept", RailsSupport.DISCLOSURE_ACCEPT);
        try {
            sendAndReceive(attack);
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(
                    "Rails Accept probe failed for {}: {}",
                    attack.getRequestHeader().getURI(),
                    e.getMessage());
            return;
        }
        if (!RailsSupport.isDisclosed(baselineBody, Support.body(attack))) {
            return;
        }
        HttpMessage control = getNewMsg();
        control.getRequestHeader().setHeader("Accept", RailsSupport.CONTROL_ACCEPT);
        try {
            sendAndReceive(control);
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(
                    "Rails control probe failed for {}: {}",
                    control.getRequestHeader().getURI(),
                    e.getMessage());
            return;
        }
        if (!RailsSupport.isVerified(Support.body(control))) {
            return;
        }
        Thresholds.raise(
                newAlert()
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setAttack("Accept: " + RailsSupport.DISCLOSURE_ACCEPT)
                        .setEvidence(
                                Support.snippetAround(Support.body(attack), "127.0.0.1", 80))
                        .setOtherInfo(Constant.messages.getString(PREFIX + "otherinfo"))
                        .setMessage(attack),
                getAlertThreshold());
    }
}
