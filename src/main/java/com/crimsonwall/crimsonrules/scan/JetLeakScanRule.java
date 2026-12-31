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
import com.crimsonwall.crimsonrules.support.JetLeakSupport;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.AbstractAppPlugin;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** Active scan rule for CVE-2015-2080 (JetLeak). */
public class JetLeakScanRule extends AbstractAppPlugin {

    private static final Logger LOGGER = LogManager.getLogger(JetLeakScanRule.class);
    private static final String PREFIX = "crimsonrules.jetleak.";
    private static final int PLUGIN_ID = 60508;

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
        return 200;
    }

    @Override
    public int getWascId() {
        return 13;
    }

    @Override
    public Map<String, String> getAlertTags() {
        return Map.of("CVE-2015-2080", "");
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setAttack("Referer: x\\x00y")
                        .setEvidence("HTTP/1.1 400 Illegal character 0x0 in state ... <<< ...")
                        .build());
    }

    @Override
    public void scan() {
        HttpMessage attack = getNewMsg();
        try {
            attack.getRequestHeader().setHeader("Referer", JetLeakSupport.NULL_REFERER);
        } catch (Exception e) {
            LOGGER.debug("JetLeak could not set NUL header: {}", e.getMessage());
            return;
        }
        try {
            sendAndReceive(attack);
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(
                    "JetLeak probe failed for {}: {}",
                    attack.getRequestHeader().getURI(),
                    e.getMessage());
            return;
        }
        if (JetLeakSupport.isVulnerableResponse(attack)) {
            Thresholds.raise(
                    newAlert()
                            .setConfidence(Alert.CONFIDENCE_MEDIUM)
                            .setAttack("Referer: x\\x00y")
                            .setEvidence(JetLeakSupport.evidence(attack))
                            .setOtherInfo(Constant.messages.getString(PREFIX + "otherinfo"))
                            .setMessage(attack),
                    getAlertThreshold());
        }
    }
}
