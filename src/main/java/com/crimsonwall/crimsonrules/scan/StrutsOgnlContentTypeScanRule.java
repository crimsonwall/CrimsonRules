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
import com.crimsonwall.crimsonrules.support.StrutsSupport.ProductProbe;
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

/** Active scan rule for CVE-2017-5638 (Struts2 S2-045) OGNL evaluation in Content-Type. */
public class StrutsOgnlContentTypeScanRule extends AbstractAppPlugin {

    private static final Logger LOGGER =
            LogManager.getLogger(StrutsOgnlContentTypeScanRule.class);
    private static final String PREFIX = "crimsonrules.strutsct.";
    private static final int PLUGIN_ID = 60505;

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
        return Map.of("OWASP_2025_A03", "", "CVE-2017-5638", "");
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setAttack("${#context[\"com.opensymphony.xwork2.dispatcher.HttpServletResponse\"].addHeader(\"X-Ack\",1234*5678)}.multipart/form-data")
                        .setEvidence("X-Ack: 7006652")
                        .build());
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        ProductProbe probe = StrutsSupport.contentTypesProbe();
        String[] payloads = StrutsSupport.contentTypePayloads(probe);
        int maxPayloads = Support.level(getAttackStrength()) == 0 ? 1 : payloads.length;
        for (int i = 0; i < maxPayloads; i++) {
            if (isStop()) {
                return;
            }
            HttpMessage attack = getNewMsg();
            attack.getRequestHeader().setHeader(HttpHeader.CONTENT_TYPE, payloads[i]);
            attack.getRequestHeader().setContentLength(attack.getRequestBody().length());
            try {
                sendAndReceive(attack);
            } catch (IOException | RuntimeException e) {
                LOGGER.debug(
                        "Struts Content-Type probe failed for {}: {}",
                        attack.getRequestHeader().getURI(),
                        e.getMessage());
                continue;
            }
            if (StrutsSupport.containsProduct(base, attack, probe.product())) {
                Thresholds.raise(
                        newAlert()
                                .setConfidence(Alert.CONFIDENCE_HIGH)
                                .setAttack(payloads[i])
                                .setEvidence(
                                        Support.snippetAround(
                                                Support.headersAndStatus(attack), probe.product(), 80))
                                .setOtherInfo(Constant.messages.getString(PREFIX + "otherinfo"))
                                .setMessage(attack),
                        getAlertThreshold());
                return;
            }
        }
    }
}
