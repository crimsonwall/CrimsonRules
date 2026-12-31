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
import com.crimsonwall.crimsonrules.support.Seen;
import com.crimsonwall.crimsonrules.support.JwtSupport;
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Support;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import net.htmlparser.jericho.Source;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.pscan.PluginPassiveScanner;

/** 60605 - passive detection of unsigned or alg:none JWT tokens in traffic. */
public class JwtNullPassiveRule extends PluginPassiveScanner {

    public static final int PLUGIN_ID = 60605;
    @Override
    public int getPluginId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return RuleSupport.msg("crimsonrules.jwtpassive.name");
    }

    @Override
    public void scanHttpRequestSend(HttpMessage msg, int id) {}

    @Override
    public void scanHttpResponseReceive(HttpMessage msg, int id, Source source) {
        if (msg == null) return;
        StringBuilder text = new StringBuilder();
        text.append(Support.fullResponse(msg)).append('\n');
        for (org.parosproxy.paros.network.HttpHeaderField h : msg.getRequestHeader().getHeaders()) {
            if (h.getValue() != null) text.append(h.getValue()).append('\n');
        }
        try {
            text.append(msg.getRequestHeader().getURI().getEscapedQuery()).append('\n');
        } catch (Exception ignored) {
        }
        if (msg.getRequestBody() != null) text.append(msg.getRequestBody().toString());
        for (String token : JwtSupport.findTokens(text.toString())) {
            boolean none = JwtSupport.isAlgNone(token);
            boolean emptySig = JwtSupport.isEmptySignature(token);
            if (!none && !emptySig) continue;
            String key = msg.getRequestHeader().getURI() + "|" + token.hashCode() + "|" + (none ? "none" : "empty");
            if (!Seen.first("JwtNullPassiveRule|" + 0 + "|" + key)) continue;
            Thresholds.raise(
                    newAlert()
                            .setAlertRef(none ? "60605/alg-none" : "60605/empty-signature")
                            .setName(RuleSupport.msg("crimsonrules.jwtpassive.alert.name"))
                            .setRisk(Alert.RISK_MEDIUM)
                            .setConfidence(Alert.CONFIDENCE_HIGH)
                            .setDescription(Constant.messages.getString("crimsonrules.jwtpassive.desc"))
                            .setSolution(Constant.messages.getString("crimsonrules.jwtpassive.soln"))
                            .setReference(Constant.messages.getString("crimsonrules.jwtpassive.refs"))
                            .setCweId(347)
                            .setWascId(15)
                            .setEvidence(
                                    (none ? "alg=none JWT " : "empty-signature JWT ")
                                            + JwtSupport.redact(token))
                            .setOtherInfo(Constant.messages.getString("crimsonrules.jwtpassive.otherinfo"))
                            .setMessage(msg),
                    getAlertThreshold());
            return;
        }
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setName(RuleSupport.msg("crimsonrules.jwtpassive.alert.name"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setEvidence("alg=none JWT eyJhbGci...abcd")
                        .build());
    }
}
