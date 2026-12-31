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
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import net.htmlparser.jericho.Source;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.pscan.PluginPassiveScanner;

/** 60600 - passive web shell UI/login fingerprint rule. */
public class WebShellUiPassiveRule extends PluginPassiveScanner {

    public static final int PLUGIN_ID = 60600;

    private record Sig(String ref, Pattern pattern, String name) {}

    private static final List<Sig> SIGS =
            List.of(
                    new Sig("60600/p0wny", Pattern.compile("(?is)p0wny@shell"), RuleSupport.msg("crimsonrules.webshellname.p0wny")),
                    new Sig("60600/b374k", Pattern.compile("(?is)(b374k-shell|b374k\\s+[23]\\.)"), RuleSupport.msg("crimsonrules.webshellname.b374k")),
                    new Sig("60600/wso", Pattern.compile("(?is)(WSO\\s+2\\.|wsoEx\\(|wsoBreadCrumps|Web Shell by oRb)"), RuleSupport.msg("crimsonrules.webshellname.wso")),
                    new Sig("60600/c99", Pattern.compile("(?is)c99shell"), RuleSupport.msg("crimsonrules.webshellname.c99")),
                    new Sig("60600/r57", Pattern.compile("(?is)r57shell"), RuleSupport.msg("crimsonrules.webshellname.r57")),
                    new Sig("60600/jspspy", Pattern.compile("(?is)(JspSpy\\s+Codz|JspSpy\\s+Ver:|JspSpyPwd)"), RuleSupport.msg("crimsonrules.webshellname.jspspy")),
                    new Sig("60600/laudanum", Pattern.compile("(?is)Laudanum.{0,300}(password|login)"), RuleSupport.msg("crimsonrules.webshellname.laudanum")));

    @Override
    public int getPluginId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return RuleSupport.msg("crimsonrules.webshellui.name");
    }

    @Override
    public void scanHttpRequestSend(HttpMessage msg, int id) {
        // Response-side only.
    }

    @Override
    public void scanHttpResponseReceive(HttpMessage msg, int id, Source source) {
        if (msg == null || msg.getResponseBody() == null) return;
        String body = Support.body(msg);
        if (body.isEmpty() || body.length() > 2_000_000) return;
        String path;
        try {
            path = msg.getRequestHeader().getURI().getPath();
        } catch (Exception e) {
            path = "";
        }
        String lowerPath = path == null ? "" : path.toLowerCase(Locale.ROOT);
        boolean executableExt =
                lowerPath.matches(".*\\.(php\\d*|phtml|jsp|jspx|asp|aspx|ashx|asmx)$");
        for (Sig sig : SIGS) {
            if (!sig.pattern().matcher(body).find()) continue;
            String key = msg.getRequestHeader().getURI() + "|" + sig.ref();
            if (!Seen.first("WebShellUiPassiveRule|" + 0 + "|" + key)) continue;
            int risk = executableExt ? Alert.RISK_HIGH : Alert.RISK_INFO;
            int confidence = executableExt ? Alert.CONFIDENCE_HIGH : Alert.CONFIDENCE_LOW;
            Thresholds.raise(
                    newAlert()
                            .setAlertRef(sig.ref())
                            .setName(sig.name())
                            .setRisk(risk)
                            .setConfidence(confidence)
                            .setDescription(Constant.messages.getString("crimsonrules.webshellui.desc"))
                            .setSolution(Constant.messages.getString("crimsonrules.webshellui.soln"))
                            .setReference(Constant.messages.getString("crimsonrules.webshellui.refs"))
                            .setCweId(506)
                            .setWascId(13)
                            .setEvidence(sig.name())
                            .setOtherInfo(Constant.messages.getString("crimsonrules.webshellui.otherinfo"))
                            .setMessage(msg),
                    getAlertThreshold());
        }
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setName(RuleSupport.msg("crimsonrules.webshellname.p0wny"))
                        .setRisk(Alert.RISK_HIGH)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setEvidence("p0wny@shell")
                        .build());
    }
}
