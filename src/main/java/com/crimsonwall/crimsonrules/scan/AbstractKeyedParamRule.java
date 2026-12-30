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

import com.crimsonwall.crimsonrules.support.Diagnostics;
import com.crimsonwall.crimsonrules.support.RuleSupport;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.core.scanner.AbstractAppParamPlugin;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;

/** Parameter-level base with metadata + request helper. */
public abstract class AbstractKeyedParamRule extends AbstractAppParamPlugin {

    private static final Logger LOGGER = LogManager.getLogger(AbstractKeyedParamRule.class);

    private final int pluginId;
    private final String key;
    private final int risk;
    private final int confidence;
    private final int cwe;
    private final int wasc;
    private final int category;
    private final String[] tags;

    protected AbstractKeyedParamRule(
            int pluginId,
            String key,
            int risk,
            int confidence,
            int cwe,
            int wasc,
            int category,
            String... tags) {
        this.pluginId = pluginId;
        this.key = key;
        this.risk = risk;
        this.confidence = confidence;
        this.cwe = cwe;
        this.wasc = wasc;
        this.category = category;
        this.tags = tags;
    }

    protected String messageKey() {
        return "crimsonrules." + key + ".";
    }

    protected HttpMessage sendParam(String param, String value) {
        HttpMessage msg = getNewMsg();
        try {
            setParameter(msg, param, value);
            sendAndReceive(msg, false);
            return msg;
        } catch (IOException | RuntimeException e) {
            Diagnostics.requestFailed();
            Diagnostics.recordFailure("param " + param + ": " + e.getMessage());
            LOGGER.debug("Param probe failed for {}: {}", param, e.getMessage());
            return null;
        }
    }

    @Override
    public int getId() {
        return pluginId;
    }

    @Override
    public String getName() {
        return RuleSupport.msg(messageKey() + "name");
    }

    @Override
    public String getDescription() {
        return RuleSupport.msg(messageKey() + "desc");
    }

    @Override
    public String getSolution() {
        return RuleSupport.msg(messageKey() + "soln");
    }

    @Override
    public String getReference() {
        return RuleSupport.msg(messageKey() + "refs");
    }

    @Override
    public int getRisk() {
        return risk;
    }

    @Override
    public int getCategory() {
        return category;
    }

    @Override
    public int getCweId() {
        return cwe;
    }

    @Override
    public int getWascId() {
        return wasc;
    }

    @Override
    public Map<String, String> getAlertTags() {
        return RuleSupport.tags(tags);
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setRisk(risk)
                        .setConfidence(confidence)
                        .setName(getName())
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(cwe)
                        .setWascId(wasc)
                        .setEvidence("example evidence")
                        .build());
    }
}
