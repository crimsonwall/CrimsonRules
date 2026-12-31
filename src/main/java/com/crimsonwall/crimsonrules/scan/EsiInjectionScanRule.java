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
import com.crimsonwall.crimsonrules.support.EsiSupport;
import com.crimsonwall.crimsonrules.support.Support;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.AbstractAppParamPlugin;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** Active scan rule for Edge Side Include (ESI) injection / processing. */
public class EsiInjectionScanRule extends AbstractAppParamPlugin {

    private static final Logger LOGGER = LogManager.getLogger(EsiInjectionScanRule.class);
    private static final String PREFIX = "crimsonrules.esi.";
    private static final int PLUGIN_ID = 60502;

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
        return 94;
    }

    @Override
    public int getWascId() {
        return 20;
    }

    @Override
    public Map<String, String> getAlertTags() {
        return Map.of("OWASP_2025_A05", "");
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setConfidence(Alert.CONFIDENCE_MEDIUM)
                        .setParam("q")
                        .setAttack("a1b2c3<!--esi-->d4e5f6<!--esx-->g7h8i9")
                        .setEvidence("a1b2c3d4e5f6<!--esx-->g7h8i9")
                        .build());
    }

    @Override
    public void scan(HttpMessage msg, String param, String value) {
        if (isStop()) {
            return;
        }
        EsiSupport.Probe probe = EsiSupport.createProbe();
        HttpMessage attack = getNewMsg();
        try {
            setParameter(attack, param, probe.payload());
            sendAndReceive(attack);
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(
                    "ESI probe failed for {} [{}]: {}",
                    attack.getRequestHeader().getURI(),
                    param,
                    e.getMessage());
            return;
        }
        String baselineBody = Support.body(msg);
        String attackBody = Support.body(attack);
        if (EsiSupport.isProcessed(baselineBody, attackBody, probe)) {
            Thresholds.raise(
                    newAlert()
                            .setConfidence(Alert.CONFIDENCE_MEDIUM)
                            .setParam(param)
                            .setAttack(probe.payload())
                            .setEvidence(probe.expected())
                            .setOtherInfo(Constant.messages.getString(PREFIX + "otherinfo"))
                            .setMessage(attack),
                    getAlertThreshold());
        }
    }
}
