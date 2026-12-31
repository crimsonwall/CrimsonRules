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
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Support;
import java.util.List;
import java.util.regex.Pattern;
import net.htmlparser.jericho.Source;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.pscan.PluginPassiveScanner;

/** 60603 - passive non-Java deserialization format marker detection. */
public class DeserializationPassiveRule extends PluginPassiveScanner {

    public static final int PLUGIN_ID = 60603;

    private static final String[][] FORMATS = {
        {"60603/php-serialized", "(?:^|[;\"'&])(?:O:\\d+:\"[A-Za-z0-9_\\\\]+\":\\d+:\\{|a:\\d+:\\{)"},
        {"60603/python-pickle", "(?<![A-Za-z0-9+/])(?:gASV|gAJ|gAWV)[A-Za-z0-9+/=]{8,}|\\x80\\x04\\x95"},
        {"60603/dotnet-serialized", "AAEAAAD/////"},
        {"60603/node-serialize", "_\\$\\$ND_FUNC\\$\\$_"},
        {"60603/python-pickle", "!!python/object"}
    };
    private static final List<Pattern> COMPILED = new java.util.ArrayList<>();
    static {
        for (String[] f : FORMATS) COMPILED.add(Pattern.compile(f[1], Pattern.DOTALL));
    }

    @Override
    public int getPluginId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return RuleSupport.msg("crimsonrules.deserialization.name");
    }

    @Override
    public void scanHttpRequestSend(HttpMessage msg, int id) {}

    @Override
    public void scanHttpResponseReceive(HttpMessage msg, int id, Source source) {
        if (msg == null) return;
        StringBuilder text = new StringBuilder();
        String reqBody = msg.getRequestBody() == null ? "" : msg.getRequestBody().toString();
        String respBody = Support.body(msg);
        if (reqBody.length() > 1_000_000 || respBody.length() > 1_000_000) return;
        text.append(reqBody).append('\n').append(respBody);
        try {
            text.append('\n').append(msg.getRequestHeader().getURI().getEscapedQuery());
        } catch (Exception ignored) {
        }
        java.util.List<String> matched = new java.util.ArrayList<>();
        for (int i = 0; i < FORMATS.length; i++) {
            if (COMPILED.get(i).matcher(text.toString()).find()) {
                matched.add(FORMATS[i][0]);
            }
        }
        if (matched.isEmpty()) return;
        String evidence = String.join(",", matched);
        String key;
        try {
            key = msg.getRequestHeader().getURI() + "|" + evidence;
        } catch (Exception e) {
            key = evidence;
        }
        if (!Seen.first("DeserializationPassiveRule|" + 0 + "|" + key)) return;
        Thresholds.raise(
                newAlert()
                        .setAlertRef(matched.get(0))
                        .setName(RuleSupport.msg("crimsonrules.deserialization.alert.name"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_MEDIUM)
                        .setDescription(Constant.messages.getString("crimsonrules.deserialization.desc"))
                        .setSolution(Constant.messages.getString("crimsonrules.deserialization.soln"))
                        .setReference(Constant.messages.getString("crimsonrules.deserialization.refs"))
                        .setCweId(502)
                        .setWascId(20)
                        .setEvidence(evidence.replace("60603/", ""))
                        .setOtherInfo(Constant.messages.getString("crimsonrules.deserialization.otherinfo"))
                        .setMessage(msg),
                getAlertThreshold());
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setName(RuleSupport.msg("crimsonrules.deserialization.alert.name"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_MEDIUM)
                        .setEvidence("php-serialized")
                        .build());
    }
}
