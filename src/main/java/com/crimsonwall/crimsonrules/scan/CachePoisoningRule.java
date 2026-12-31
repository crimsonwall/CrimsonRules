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

import com.crimsonwall.crimsonrules.config.CrimsonRulesConfig;
import com.crimsonwall.crimsonrules.support.Thresholds;
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Support;
import java.util.Map;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.core.scanner.Plugin;
import org.parosproxy.paros.network.HttpMessage;

/** 60557 - opt-in isolated web cache poisoning via unkeyed headers. */
public class CachePoisoningRule extends AbstractKeyedHostRule {

    public CachePoisoningRule() {
        super(
                60557,
                "cachepoisoning",
                Alert.RISK_HIGH,
                Alert.CONFIDENCE_MEDIUM,
                349,
                20,
                Category.MISC,
                "OWASP_2025_A06");
    }

    @Override
    public void scan() {
        if (!CrimsonRulesConfig.ALLOW_CACHE_POISONING.get()
                || getAttackStrength() != Plugin.AttackStrength.INSANE) {
            return;
        }
        String canaryHost = "crimsoncache-" + Support.randomString(8) + ".invalid";
        String path = "/crimsoncache-" + Support.randomString(12);
        HttpMessage attack = doRequest("GET", path, "", null, null,
                Map.of("X-Forwarded-Host", canaryHost), true, false, false, false);
        if (attack == null || !Support.body(attack).contains(canaryHost)) {
            return;
        }
        HttpMessage replay = doRequest("GET", path, "", null, null, null, true, false, false, false);
        if (replay != null && Support.body(replay).contains(canaryHost)) {
            Thresholds.raise(
                    newAlert()
                            .setAlertRef("60557/x-forwarded-host")
                            .setName(RuleSupport.msg(messageKey() + "alert.name"))
                            .setRisk(Alert.RISK_HIGH)
                            .setConfidence(Alert.CONFIDENCE_MEDIUM)
                            .setDescription(getDescription())
                            .setSolution(getSolution())
                            .setReference(getReference())
                            .setCweId(getCweId())
                            .setWascId(getWascId())
                            .setTags(getAlertTags())
                            .setAttack("X-Forwarded-Host reflected and replayed from cache on isolated path " + path)
                            .setEvidence(canaryHost)
                            .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                            .setMessage(replay),
                    getAlertThreshold());
        }
    }
}
