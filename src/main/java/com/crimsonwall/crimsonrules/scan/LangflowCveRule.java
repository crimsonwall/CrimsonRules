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

/** 60539 - Langflow CVE-2025-3248 pure Python arithmetic exception marker. */
public class LangflowCveRule extends AbstractKeyedHostRule {

    public LangflowCveRule() {
        super(
                60539,
                "langflow",
                Alert.RISK_HIGH,
                Alert.CONFIDENCE_HIGH,
                94,
                20,
                Category.INJECTION,
                "OWASP_2025_A05");
    }

    @Override
    public void scan() {
        int x = Support.randomInt(1000, 9999);
        int y = Support.randomInt(1000, 9999);
        String product = Integer.toString(x * y);
        String body = "{\"code\": \"@exec('raise Exception(" + x + "*" + y + ")')\\ndef foo():\\n  pass\"}";
        HttpMessage msg = doRequest("POST", "/api/v1/validate/code", "", body, "application/json",
                null, true, false, false, false);
        if (msg == null) {
            return;
        }
        int st = Support.status(msg);
        if ((st == 200 || st == 500)
                && Support.body(msg).contains(product)
                && !Support.body(msg).contains(x + "*" + y)) {
            Thresholds.raise(
                    newAlert()
                            .setAlertRef("60539/langflow-code-eval")
                            .setName(RuleSupport.msg(messageKey() + "alert.name"))
                            .setRisk(Alert.RISK_HIGH)
                            .setConfidence(Alert.CONFIDENCE_HIGH)
                            .setDescription(getDescription())
                            .setSolution(getSolution())
                            .setReference(getReference())
                            .setCweId(getCweId())
                            .setWascId(getWascId())
                            .setTags(getAlertTags())
                            .setAttack(body)
                            .setEvidence(product)
                            .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                            .setMessage(msg),
                    getAlertThreshold());
        }
    }

    // A finding means that the access works without authentication.
    @Override
    protected boolean needsAnonymous() {
        return true;
    }
}
