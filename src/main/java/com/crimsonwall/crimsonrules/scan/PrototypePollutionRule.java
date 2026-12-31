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
import org.json.JSONObject;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** 60515 - server-side prototype pollution differential probe. */
public class PrototypePollutionRule extends AbstractKeyedAppRule {

    public PrototypePollutionRule() {
        super(
                60515,
                "prototypepollution",
                Alert.RISK_MEDIUM,
                Alert.CONFIDENCE_LOW,
                1321,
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
        scanJson(base);
        scanQuery(base);
    }

    private void scanJson(HttpMessage base) {
        String body = base.getRequestBody().toString();
        if (body == null || !body.trim().startsWith("{")) {
            return;
        }
        JSONObject root;
        try {
            root = new JSONObject(body);
        } catch (Exception e) {
            return;
        }
        if (root.length() == 0) {
            return;
        }
        String token = Support.randomString(10);
        JSONObject control = new JSONObject(root.toString());
        control.put("crimsonNeutral", token);
        JSONObject proto = new JSONObject();
        proto.put("crimsonPolluted", token);
        JSONObject attack = new JSONObject(root.toString());
        attack.put("__proto__", proto);
        String controlBody = control.toString();
        String attackBody = attack.toString();
        HttpMessage controlResp = postBody(base, controlBody);
        HttpMessage attackResp = postBody(base, attackBody);
        if (controlResp == null || attackResp == null) {
            return;
        }
        if (materiallyDifferent(controlResp, attackResp, attackBody)
                && confirmed(controlResp, attackResp, attackBody)) {
            // The request body can hold passwords. Show only the added property.
            raise("60515/json-proto", "__proto__ JSON property", "__proto__ property added", attackResp);
        }
        JSONObject attack2 = new JSONObject(root.toString());
        attack2.put("constructor", new JSONObject().put("prototype", proto));
        String attack2Body = attack2.toString();
        HttpMessage attack2Resp = postBody(base, attack2Body);
        if (attack2Resp != null
                && materiallyDifferent(controlResp, attack2Resp, attack2Body)
                && confirmed(controlResp, attack2Resp, attack2Body)) {
            raise("60515/json-constructor-proto", "constructor.prototype JSON property",
                    "constructor.prototype property added", attack2Resp);
        }
    }

    private void scanQuery(HttpMessage base) {
        if (Support.level(getAttackStrength()) < 1) {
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
        HttpMessage baseline =
                doRequest("GET", null, query, null, null, null, false, false, false, false);
        if (baseline == null) {
            return;
        }
        String token = Support.randomString(8);
        String injected = query + "&__proto__%5BcrimsonPolluted%5D=" + token;
        HttpMessage attack =
                doRequest("GET", null, injected, null, null, null, false, false, false, false);
        if (attack != null
                && materiallyDifferent(baseline, attack, injected)
                && confirmed(baseline, attack, injected)) {
            raise("60515/query-proto", "__proto__ query parameter",
                    "__proto__[crimsonPolluted] query parameter added", attack);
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

    private HttpMessage postBody(HttpMessage base, String body) {
        try {
            String path = base.getRequestHeader().getURI().getPath();
            String query = base.getRequestHeader().getURI().getEscapedQuery();
            return doRequest(
                    "POST",
                    path,
                    query,
                    body,
                    "application/json",
                    null,
                    false,
                    false,
                    false,
                    false);
        } catch (Exception e) {
            return null;
        }
    }

    private static boolean materiallyDifferent(HttpMessage first, HttpMessage second, String payload) {
        int s1 = Support.status(first);
        int s2 = Support.status(second);
        String b1 = Support.compact(Support.body(first));
        String b2 = Support.compact(Support.body(second));
        if (s2 >= 400 || s2 == 0) {
            return false;
        }
        if (b2.contains(payload)) {
            return false;
        }
        if (s1 != s2) {
            return true;
        }
        if (b1.equals(b2)) {
            return false;
        }
        int max = Math.max(1, Math.max(b1.length(), b2.length()));
        return Math.abs(b1.length() - b2.length()) / (double) max >= 0.25;
    }

    private void raise(String ref, String attack, String payload, HttpMessage msg) {
        Thresholds.raise(
                newAlert()
                        .setAlertRef(ref)
                        .setName(RuleSupport.msg(messageKey() + "alert.name"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_LOW)
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setAttack(attack)
                        .setEvidence(Support.snippetAround(Support.body(msg), "?", 80))
                        .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                        .setMessage(msg),
                getAlertThreshold());
    }
}
