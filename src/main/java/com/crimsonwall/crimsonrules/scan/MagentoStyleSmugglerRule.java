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
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Support;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** 60526 - Adobe Commerce / Magento arithmetic-marker template injection probe. */
public class MagentoStyleSmugglerRule extends AbstractKeyedParamRule {

    public MagentoStyleSmugglerRule() {
        super(
                60526,
                "magentotemplate",
                Alert.RISK_HIGH,
                Alert.CONFIDENCE_MEDIUM,
                1336,
                20,
                Category.INJECTION,
                "OWASP_2025_A05");
    }

    @Override
    public void scan(HttpMessage msg, String param, String value) {
        HttpMessage base = getBaseMsg();
        String text = Support.fullResponse(base).toLowerCase();
        boolean magento =
                text.contains("magento")
                        || text.contains("mage-cache")
                        || text.contains("/static/version")
                        || text.contains("x-magento-")
                        || (text.contains("/static/") && text.contains("/media/"));
        if (!magento) {
            return;
        }
        String baseline = Support.body(base);
        int x = Support.randomInt(1000, 9999);
        int y = Support.randomInt(1000, 9999);
        String product = Integer.toString(x * y);
        if (baseline.contains(product)) {
            return;
        }
        String[] payloads = {"{{" + x + "*" + y + "}}", "${" + x + "*" + y + "}", "#{" + x + "*" + y + "}"};
        for (String payload : payloads) {
            if (isStop()) {
                return;
            }
            HttpMessage attack = sendParam(param, payload);
            if (attack == null) {
                continue;
            }
            String body = Support.body(attack);
            if (body.contains(product) && !body.contains(payload)) {
                Thresholds.raise(
                        newAlert()
                                .setAlertRef("60526/style-smuggler")
                                .setName(RuleSupport.msg(messageKey() + "alert.name"))
                                .setRisk(Alert.RISK_HIGH)
                                .setConfidence(Alert.CONFIDENCE_MEDIUM)
                                .setDescription(getDescription())
                                .setSolution(getSolution())
                                .setReference(getReference())
                                .setCweId(getCweId())
                                .setWascId(getWascId())
                                .setTags(getAlertTags())
                                .setParam(param)
                                .setAttack(payload)
                                .setEvidence(product)
                                .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                                .setMessage(attack),
                        getAlertThreshold());
                return;
            }
        }
    }
}
