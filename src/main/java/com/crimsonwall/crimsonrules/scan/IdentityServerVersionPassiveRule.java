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
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import net.htmlparser.jericho.Source;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.pscan.PluginPassiveScanner;

/**
 * 60604 - passive detection of IdentityServer4/Duende assembly/package versions
 * exposed in stack traces or published .deps.json files.
 */
public class IdentityServerVersionPassiveRule extends PluginPassiveScanner {

    public static final int PLUGIN_ID = 60604;

    private static final Pattern[] PATTERNS = {
        Pattern.compile("(?i)IdentityServer4,\\s*Version=(\\d+\\.\\d+\\.\\d+(?:\\.\\d+)?)"),
        Pattern.compile("(?i)Duende\\.IdentityServer,\\s*Version=(\\d+\\.\\d+\\.\\d+(?:\\.\\d+)?)"),
        Pattern.compile("(?i)\"IdentityServer4/(\\d+\\.\\d+\\.\\d+(?:\\.\\d+)?)\""),
        Pattern.compile("(?i)\"Duende\\.IdentityServer/(\\d+\\.\\d+\\.\\d+(?:\\.\\d+)?)\"")
    };

    @Override
    public int getPluginId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return RuleSupport.msg("crimsonrules.identityserver4.version.name");
    }

    @Override
    public void scanHttpRequestSend(HttpMessage msg, int id) {}

    @Override
    public void scanHttpResponseReceive(HttpMessage msg, int id, Source source) {
        if (msg == null || msg.getResponseBody() == null) return;
        String body = Support.body(msg);
        if (body.isEmpty() || body.length() > 2_000_000) return;
        for (Pattern pattern : PATTERNS) {
            Matcher m = pattern.matcher(body);
            if (!m.find()) continue;
            String version = m.group(1);
            boolean identityServer4 = m.group().toLowerCase(java.util.Locale.ROOT).contains("identityserver4");
            Thresholds.raise(
                    newAlert()
                            .setAlertRef("60604/version-disclosure")
                            .setName(
                                    identityServer4
                                            ? "IdentityServer4 Version Disclosure (EOL)"
                                            : "Duende IdentityServer Version Disclosure")
                            .setRisk(identityServer4 ? Alert.RISK_MEDIUM : Alert.RISK_INFO)
                            .setConfidence(Alert.CONFIDENCE_HIGH)
                            .setDescription(Constant.messages.getString("crimsonrules.identityserver4.version.desc"))
                            .setSolution(Constant.messages.getString("crimsonrules.identityserver4.version.soln"))
                            .setReference(Constant.messages.getString("crimsonrules.identityserver4.version.refs"))
                            .setCweId(1104)
                            .setWascId(13)
                            .setEvidence((identityServer4 ? "IdentityServer4 " : "Duende.IdentityServer ") + version)
                            .setOtherInfo(Constant.messages.getString("crimsonrules.identityserver4.version.otherinfo"))
                            .setMessage(msg),
                    getAlertThreshold());
            return;
        }
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setName(RuleSupport.msg("crimsonrules.identityserver4.version.name"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setEvidence("IdentityServer4 4.1.2.0")
                        .build());
    }
}
