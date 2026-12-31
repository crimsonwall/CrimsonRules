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
import com.crimsonwall.crimsonrules.support.HostHeaderSupport;
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Support;
import java.util.HashMap;
import java.util.Map;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** 60517 - Host header path/query/fragment confusion (Starlette BadHost class). */
public class HostPathConfusionRule extends AbstractKeyedHostRule {

    public HostPathConfusionRule() {
        super(
                60517,
                "hostpathconfusion",
                Alert.RISK_MEDIUM,
                Alert.CONFIDENCE_MEDIUM,
                20,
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
        String host = HostHeaderSupport.originalHost(base);
        if (host.isEmpty()) {
            return;
        }
        // Compare with a fresh answer. The stored message can be old.
        HttpMessage fresh = send(null);
        HttpMessage again = fresh == null ? null : send(null);
        if (again == null || differs(fresh, again)) {
            // The page changes by itself, so a difference proves nothing.
            return;
        }
        int baseStatus = Support.status(fresh);
        String[] suffixes = {"/crimson", "?crimson=1", "#crimson"};
        for (String suffix : suffixes) {
            if (isStop()) {
                return;
            }
            String marker = "crimsonpath" + Support.randomString(6);
            String hostValue = host + suffix.replace("crimson", marker);
            HttpMessage attack = send(hostValue);
            if (attack == null) {
                continue;
            }
            int status = Support.status(attack);
            // An error answer is the correct reaction to a bad Host header.
            if (status < 200 || status >= 300 || !differs(fresh, attack)) {
                continue;
            }
            HttpMessage repeat = send(hostValue);
            if (repeat != null
                    && !differs(attack, repeat)
                    && !Support.body(attack).contains(marker)) {
                Thresholds.raise(
                        newAlert()
                                .setAlertRef("60517/path-confusion")
                                .setName(RuleSupport.msg(messageKey() + "alert.name"))
                                .setRisk(Alert.RISK_MEDIUM)
                                .setConfidence(Alert.CONFIDENCE_MEDIUM)
                                .setDescription(getDescription())
                                .setSolution(getSolution())
                                .setReference(getReference())
                                .setCweId(getCweId())
                                .setWascId(getWascId())
                                .setTags(getAlertTags())
                                .setAttack("Host: " + hostValue)
                                .setEvidence("baseline status=" + baseStatus + ", attack status=" + status)
                                .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                                .setMessage(attack),
                        getAlertThreshold());
                return;
            }
        }
    }

    private HttpMessage send(String hostValue) {
        HttpMessage msg = getNewMsg();
        if (hostValue != null) {
            Map<String, Object> props = new HashMap<>();
            props.put("host", hostValue);
            msg.setUserObject(props);
        }
        try {
            sendAndReceive(msg, false);
            return msg;
        } catch (Exception e) {
            return null;
        }
    }

    static boolean differs(HttpMessage first, HttpMessage second) {
        if (Support.status(first) != Support.status(second)) {
            return true;
        }
        String a = Support.compact(Support.body(first));
        String b = Support.compact(Support.body(second));
        int max = Math.max(1, Math.max(a.length(), b.length()));
        return !a.equals(b) && Math.abs(a.length() - b.length()) / (double) max >= 0.25;
    }
}
