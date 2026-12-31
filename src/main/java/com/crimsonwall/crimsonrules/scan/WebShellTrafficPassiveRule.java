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
import java.util.regex.Pattern;
import net.htmlparser.jericho.Source;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.pscan.PluginPassiveScanner;

/** 60601 - passive web shell management-traffic heuristic rule. */
public class WebShellTrafficPassiveRule extends PluginPassiveScanner {

    public static final int PLUGIN_ID = 60601;

    private static final Pattern GODZILLA =
            Pattern.compile("^[0-9A-Fa-f]{16}[A-Za-z0-9+/=]{20,}[0-9A-Fa-f]{16}$", Pattern.DOTALL);
    private static final Pattern NOT_HEX = Pattern.compile("[G-Zg-z+/=]");
    private static final Pattern CHOPPER =
            Pattern.compile("(?is)(@ini_set\\s*\\(\\s*['\"]display_errors['\"].*?0|set_time_limit\\s*\\(\\s*0|eval\\s*\\(|assert\\s*\\(|base64_decode\\s*\\()");
    private static final Pattern CHOPPER2 =
            Pattern.compile("(?i)(\\$_POST|\\$_REQUEST|\\$_GET)\\s*\\[['\"]?[\\w-]{1,6}['\"]?\\]");

    @Override
    public int getPluginId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return RuleSupport.msg("crimsonrules.webshelltraffic.name");
    }

    @Override
    public void scanHttpRequestSend(HttpMessage msg, int id) {}

    @Override
    public void scanHttpResponseReceive(HttpMessage msg, int id, Source source) {
        if (msg == null) return;
        String path;
        try {
            path = msg.getRequestHeader().getURI().getPath();
        } catch (Exception e) {
            path = "";
        }
        String lower = path == null ? "" : path.toLowerCase(Locale.ROOT);
        if (!lower.matches(".*\\.(php\\d*|phtml|jsp|jspx|asp|aspx|ashx|asmx)$")) return;
        String reqBody = msg.getRequestBody() == null ? "" : msg.getRequestBody().toString();
        String respBody = Support.body(msg);
        if (reqBody.length() > 500_000 || respBody.length() > 500_000) return;

        // China Chopper / AntSword style PHP code payload in request.
        if ("POST".equalsIgnoreCase(msg.getRequestHeader().getMethod())
                && CHOPPER.matcher(reqBody).find()
                && CHOPPER2.matcher(reqBody).find()) {
            raise("60601/china-chopper", RuleSupport.msg("crimsonrules.webshellname.china-chopper"),
                    "China Chopper / AntSword request pattern", Alert.RISK_HIGH, Alert.CONFIDENCE_MEDIUM, msg);
        }
        // Godzilla base64 response structure: 16 hex + base64 + 16 hex.
        String trimmed = respBody.trim();
        if ("POST".equalsIgnoreCase(msg.getRequestHeader().getMethod())
                && isGodzilla(trimmed) && reqBody.length() > 20) {
            raise("60601/godzilla", RuleSupport.msg("crimsonrules.webshellname.godzilla"),
                    "Godzilla-like base64 response structure", Alert.RISK_HIGH, Alert.CONFIDENCE_MEDIUM, msg);
        }
        // Behinder/encrypted shells: conservative repeated high-entropy POST heuristic.
        if ("POST".equalsIgnoreCase(msg.getRequestHeader().getMethod())
                && reqBody.length() >= 48
                && entropy(reqBody) > 5.0
                && !trimmed.isEmpty()
                && !trimmed.toLowerCase(Locale.ROOT).contains("<html")
                && !"application/json".equals(Support.requestContentType(msg))) {
            String key = msg.getRequestHeader().getHostName() + lower;
            int count = Seen.count("behinder|" + key);
            if (count == 3) {
                raise("60601/behinder", RuleSupport.msg("crimsonrules.webshellname.behinder"),
                        "Possible encrypted shell traffic (Behinder/Godzilla-like)", Alert.RISK_MEDIUM,
                        Alert.CONFIDENCE_LOW, msg);
            }
        }
    }

    // A SHA-256 text is all hex. Real protocol data has other characters in the middle.
    static boolean isGodzilla(String body) {
        return GODZILLA.matcher(body).matches()
                && NOT_HEX.matcher(body.substring(16, body.length() - 16)).find();
    }

    private static double entropy(String s) {
        if (s.isEmpty()) return 0;
        int[] counts = new int[256];
        for (int i = 0; i < s.length(); i++) counts[s.charAt(i) & 0xff]++;
        double h = 0;
        for (int c : counts) {
            if (c == 0) continue;
            double p = c / (double) s.length();
            h -= p * (Math.log(p) / Math.log(2));
        }
        return h;
    }

    private void raise(String ref, String name, String evidence, int risk, int confidence, HttpMessage msg) {
        Thresholds.raise(
                newAlert()
                        .setAlertRef(ref)
                        .setName(name)
                        .setRisk(risk)
                        .setConfidence(confidence)
                        .setDescription(Constant.messages.getString("crimsonrules.webshelltraffic.desc"))
                        .setSolution(Constant.messages.getString("crimsonrules.webshelltraffic.soln"))
                        .setReference(Constant.messages.getString("crimsonrules.webshelltraffic.refs"))
                        .setCweId(506)
                        .setWascId(20)
                        .setEvidence(RuleSupport.evidenceFor(msg, null, evidence))
                        .setOtherInfo(Constant.messages.getString("crimsonrules.webshelltraffic.otherinfo"))
                        .setMessage(msg),
                getAlertThreshold());
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setName(RuleSupport.msg("crimsonrules.webshellname.godzilla"))
                        .setRisk(Alert.RISK_HIGH)
                        .setConfidence(Alert.CONFIDENCE_MEDIUM)
                        .setEvidence("16hex+base64+16hex response")
                        .build());
    }
}
