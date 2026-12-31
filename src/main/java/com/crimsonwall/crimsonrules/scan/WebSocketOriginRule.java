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
import java.util.Locale;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** 60566 - WebSocket Origin validation / CSWSH handshake check (no frames sent). */
public class WebSocketOriginRule extends AbstractKeyedAppRule {

    public WebSocketOriginRule() {
        super(
                60566,
                "websocketorigin",
                Alert.RISK_MEDIUM,
                Alert.CONFIDENCE_HIGH,
                346,
                20,
                Category.MISC,
                "OWASP_2025_A06");
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null) return;
        String upgrade = base.getRequestHeader().getHeader("Upgrade");
        if (upgrade == null || !upgrade.toLowerCase(Locale.ROOT).contains("websocket")) {
            return;
        }
        boolean authenticated = base.getRequestHeader().getHeader("Cookie") != null
                || base.getRequestHeader().getHeader("Authorization") != null;
        String[] origins = {"https://crimsonrules-" + Support.randomString(8) + ".invalid", "null"};
        for (String origin : origins) {
            if (isStop()) return;
            HttpMessage attack = getNewMsg();
            attack.getRequestHeader().setHeader("Origin", origin);
            try {
                sendAndReceive(attack, false);
            } catch (Exception e) {
                continue;
            }
            if (Support.status(attack) == 101) {
                Thresholds.raise(
                        newAlert()
                                .setAlertRef("60566/" + (origin.equals("null") ? "null-origin" : "foreign-origin"))
                                .setName(RuleSupport.msg(messageKey() + "alert.name"))
                                .setRisk(authenticated ? Alert.RISK_HIGH : Alert.RISK_MEDIUM)
                                .setConfidence(Alert.CONFIDENCE_HIGH)
                                .setDescription(getDescription())
                                .setSolution(getSolution())
                                .setReference(getReference())
                                .setCweId(getCweId())
                                .setWascId(getWascId())
                                .setTags(getAlertTags())
                                .setAttack("Origin: " + origin)
                                .setEvidence("101 Switching Protocols with foreign Origin")
                                .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                                .setMessage(attack),
                        getAlertThreshold());
                return;
            }
        }
    }
}
