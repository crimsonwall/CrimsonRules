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
import com.crimsonwall.crimsonrules.support.StrutsSupport;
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
import org.parosproxy.paros.network.HttpMessage;

/** Active scan rule for CVE-2018-11776 (Struts2 S2-057) namespace OGNL evaluation. */
public class StrutsNamespaceOgnlScanRule extends AbstractAppPlugin {

    private static final Logger LOGGER = LogManager.getLogger(StrutsNamespaceOgnlScanRule.class);
    private static final String PREFIX = "crimsonrules.strutsns.";
    private static final int PLUGIN_ID = 60506;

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
        return Map.of("OWASP_2025_A03", "", "CVE-2018-11776", "");
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setAttack("/$%7B(1234*5678)%7D")
                        .setEvidence("7006652")
                        .build());
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        String originalPath;
        try {
            originalPath = base.getRequestHeader().getURI().getPath();
        } catch (Exception e) {
            return;
        }
        int x = Support.randomInt(1000, 9999);
        int y = Support.randomInt(1000, 9999);
        String product = StrutsSupport.product(x, y);
        if (Support.fullResponse(base).contains(product)) {
            return;
        }
        HttpMessage attack = getNewMsg();
        String attackPath = StrutsSupport.namespacePath(originalPath, x, y);
        try {
            attack.getRequestHeader().getURI().setEscapedPath(attackPath);
        } catch (Exception e) {
            LOGGER.debug("Could not build Struts namespace path {}: {}", attackPath, e.getMessage());
            return;
        }
        attack.getRequestHeader().setContentLength(attack.getRequestBody().length());
        try {
            sendAndReceive(attack);
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(
                    "Struts namespace probe failed for {}: {}",
                    attack.getRequestHeader().getURI(),
                    e.getMessage());
            return;
        }
        if (Support.fullResponse(attack).contains(product)) {
            Thresholds.raise(
                    newAlert()
                            .setConfidence(Alert.CONFIDENCE_HIGH)
                            .setAttack(attackPath)
                            .setEvidence(Support.snippetAround(Support.fullResponse(attack), product, 80))
                            .setOtherInfo(Constant.messages.getString(PREFIX + "otherinfo"))
                            .setMessage(attack),
                    getAlertThreshold());
        }
    }
}
