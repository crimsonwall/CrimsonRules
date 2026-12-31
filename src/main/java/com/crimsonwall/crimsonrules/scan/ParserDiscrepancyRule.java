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
import java.util.List;
import java.util.Map;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.core.scanner.Plugin;
import org.parosproxy.paros.network.HttpMessage;

/** 60514 - conservative HTTP/1.1 parser-shape differential (opt-in, no bodies). */
public class ParserDiscrepancyRule extends AbstractKeyedAppRule {

    public ParserDiscrepancyRule() {
        super(
                60514,
                "parserdiscrepancy",
                Alert.RISK_LOW,
                Alert.CONFIDENCE_LOW,
                444,
                20,
                Category.MISC,
                "OWASP_2025_A06");
    }

    @Override
    public void scan() {
        if (!CrimsonRulesConfig.ALLOW_INTRUSIVE.get()
                || getAttackStrength() != Plugin.AttackStrength.INSANE) {
            return;
        }
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        String path;
        String query;
        try {
            path = base.getRequestHeader().getURI().getPath();
            query = base.getRequestHeader().getURI().getEscapedQuery();
        } catch (Exception e) {
            return;
        }
        String method = base.getRequestHeader().getMethod();
        if (!"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)) {
            return;
        }
        HttpMessage baseline =
                doRequest(method, path, query, null, null, null, false, false, false, false);
        if (baseline == null) {
            return;
        }
        int baseStatus = Support.status(baseline);
        String baseBody = Support.compact(Support.body(baseline));
        String[][] variants = {
            {"Connection", "close"},
            {"Connection", "keep-alive"},
            {"Connection", "keep-alive, X-Forwarded-For"}
        };
        for (String[] variant : variants) {
            if (isStop()) {
                return;
            }
            HttpMessage attack =
                    doRequest(
                            method,
                            path,
                            query,
                            null,
                            null,
                            Map.of(variant[0], variant[1]),
                            false,
                            false,
                            false,
                            false);
            if (attack == null) {
                continue;
            }
            int status = Support.status(attack);
            String body = Support.compact(Support.body(attack));
            if ((status != baseStatus
                            || (body.length() != baseBody.length() && !body.equals(baseBody)))
                    && isStableDifference(baseline, attack)) {
                Thresholds.raise(
                        newAlert()
                                .setAlertRef("60514/header-shape")
                                .setName(RuleSupport.msg(messageKey() + "alert.name"))
                                .setRisk(Alert.RISK_LOW)
                                .setConfidence(Alert.CONFIDENCE_LOW)
                                .setDescription(getDescription())
                                .setSolution(getSolution())
                                .setReference(getReference())
                                .setCweId(getCweId())
                                .setWascId(getWascId())
                                .setTags(getAlertTags())
                                .setAttack(variant[0] + ": " + variant[1])
                                .setEvidence("baseline status=" + baseStatus + ", variant status=" + status)
                                .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                                .setMessage(attack),
                        getAlertThreshold());
                return;
            }
        }
    }

    // One sample can differ by chance. The baseline must be stable and the answer must repeat.
    private boolean isStableDifference(HttpMessage baseline, HttpMessage attack) {
        HttpMessage baseline2 = baseline.cloneRequest();
        HttpMessage attack2 = attack.cloneRequest();
        try {
            sendAndReceive(baseline2, false);
            sendAndReceive(attack2, false);
        } catch (java.io.IOException | RuntimeException e) {
            return false;
        }
        return same(baseline, baseline2) && same(attack, attack2) && !same(baseline2, attack2);
    }

    private static boolean same(HttpMessage first, HttpMessage second) {
        return Support.status(first) == Support.status(second)
                && Support.compact(Support.body(first))
                        .equals(Support.compact(Support.body(second)));
    }
}
