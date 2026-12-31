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
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** 60516 - ORM lookup/filter operator leak differential probe. */
public class OrmLeakRule extends AbstractKeyedAppRule {

    public OrmLeakRule() {
        super(
                60516,
                "ormleak",
                Alert.RISK_MEDIUM,
                Alert.CONFIDENCE_LOW,
                943,
                20,
                Category.INJECTION,
                "OWASP_2025_A05");
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        String query;
        try {
            query = base.getRequestHeader().getURI().getEscapedQuery();
        } catch (Exception e) {
            return;
        }
        if (query == null || query.isBlank()) {
            return;
        }
        String[] parts = query.split("&", -1);
        int limit = Math.min(parts.length, 4);
        HttpMessage baseline =
                doRequest("GET", null, query, null, null, null, false, false, false, false);
        if (baseline == null) {
            return;
        }
        for (int i = 0; i < limit; i++) {
            if (isStop()) {
                return;
            }
            String key = parts[i];
            int eq = key.indexOf('=');
            if (eq >= 0) {
                key = key.substring(0, eq);
            }
            String decoded;
            try {
                decoded = URLDecoder.decode(key, StandardCharsets.UTF_8);
            } catch (Exception e) {
                decoded = key;
            }
            String controlKey = URLEncoder.encode(decoded + "__zzz", StandardCharsets.UTF_8);
            String controlQuery = withParamKey(query, i, controlKey);
            HttpMessage control =
                    doRequest("GET", null, controlQuery, null, null, null, false, false, false, false);
            if (control == null) {
                continue;
            }
            for (String suffix : new String[] {"__startswith", "__contains", "__gt"}) {
                String probeKey = URLEncoder.encode(decoded + suffix, StandardCharsets.UTF_8);
                String probeQuery = withParamKey(query, i, probeKey);
                HttpMessage attack =
                        doRequest("GET", null, probeQuery, null, null, null, false, false, false, false);
                if (attack == null) {
                    continue;
                }
                if (materiallyDifferent(control, attack, probeQuery)
                        && confirmed(control, attack, probeQuery)) {
                    Thresholds.raise(
                            newAlert()
                                    .setAlertRef("60516/lookup-differential")
                                    .setName(RuleSupport.msg(messageKey() + "alert.name"))
                                    .setParam(decoded)
                                    .setRisk(Alert.RISK_MEDIUM)
                                    .setConfidence(Alert.CONFIDENCE_LOW)
                                    .setDescription(getDescription())
                                    .setSolution(getSolution())
                                    .setReference(getReference())
                                    .setCweId(getCweId())
                                    .setWascId(getWascId())
                                    .setTags(getAlertTags())
                                    .setAttack(probeKey + "=probe")
                                    .setEvidence("response differs from neutral lookup control")
                                    .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                                    .setMessage(attack),
                            getAlertThreshold());
                    return;
                }
            }
        }
    }

    // One sample can differ by chance. The control must be stable and the attack must repeat.
    private boolean confirmed(HttpMessage control, HttpMessage attack, String payload) {
        HttpMessage control2 = control.cloneRequest();
        HttpMessage attack2 = attack.cloneRequest();
        try {
            sendAndReceive(control2, false);
            sendAndReceive(attack2, false);
        } catch (java.io.IOException | RuntimeException e) {
            return false;
        }
        return !materiallyDifferent(control, control2, payload)
                && materiallyDifferent(control2, attack2, payload);
    }

    private static String withParamKey(String query, int index, String newKey) {
        String[] parts = query.split("&", -1);
        if (index < 0 || index >= parts.length) {
            return query;
        }
        parts[index] = newKey + "=1";
        return String.join("&", parts);
    }

    private static boolean materiallyDifferent(HttpMessage control, HttpMessage attack, String payload) {
        int cs = Support.status(control);
        int as = Support.status(attack);
        if (as < 200 || as >= 400 || cs < 200 || cs >= 400 || as != cs) {
            return false;
        }
        String cb = Support.compact(Support.body(control));
        String ab = Support.compact(Support.body(attack));
        if (ab.contains(payload) || cb.equals(ab)) {
            return false;
        }
        int max = Math.max(1, Math.max(cb.length(), ab.length()));
        return Math.abs(cb.length() - ab.length()) / (double) max >= 0.25;
    }
}
