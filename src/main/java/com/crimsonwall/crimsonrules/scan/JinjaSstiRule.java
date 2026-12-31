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
import java.util.ArrayList;
import java.util.List;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** 60542 - Jinja2/Flask SSTI with Jinja-specific derived markers. */
public class JinjaSstiRule extends AbstractKeyedParamRule {

    public JinjaSstiRule() {
        super(
                60542,
                "jinja",
                Alert.RISK_HIGH,
                Alert.CONFIDENCE_MEDIUM,
                1336,
                20,
                Category.INJECTION,
                "OWASP_2025_A05",
                "WSTG_INPV_18");
    }

    @Override
    public void scan(HttpMessage msg, String param, String value) {
        String baseline = Support.body(getBaseMsg());
        int hits = 0;
        List<String[]> probes = new ArrayList<>();
        int x = Support.randomInt(3, 7);
        String token = Support.randomString(3).toLowerCase(java.util.Locale.ROOT);
        probes.add(new String[] {"{{" + x + "*'" + token + "'}}", token.repeat(x), "jinja-string-mul"});
        int a = Support.randomInt(20, 99);
        int b = Support.randomInt(3, 9);
        probes.add(new String[] {"{{" + a + "//" + b + "}}", String.valueOf(a / b), "jinja-floor"});
        probes.add(new String[] {"{{range(3)|list}}", "[0, 1, 2]", "jinja-range"});
        if (Support.level(getAttackStrength()) >= 2) {
            probes.add(new String[] {"\"}}{{" + a + "*" + b + "}}{{\"", String.valueOf(a * b), "jinja-breakout"});
        }
        for (String[] probe : probes) {
            if (isStop()) {
                return;
            }
            String payload = probe[0];
            String expected = probe[1];
            if (baseline.contains(expected) || payload.contains(expected)) {
                continue;
            }
            HttpMessage attack = sendParam(param, payload);
            if (attack == null) {
                continue;
            }
            String body = Support.body(attack);
            if (body.contains(expected) && !body.contains(payload)) {
                hits++;
                if (hits >= 2) {
                    Thresholds.raise(
                            newAlert()
                                    .setAlertRef("60542/" + probe[2])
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
                                    .setEvidence(expected)
                                    .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                                    .setMessage(attack),
                            getAlertThreshold());
                    return;
                }
            }
        }
    }
}
