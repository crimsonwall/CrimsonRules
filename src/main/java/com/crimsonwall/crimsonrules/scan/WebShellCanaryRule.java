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
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** 60565 - opt-in safe canary probe for minimal echo/eval web shells. */
public class WebShellCanaryRule extends AbstractKeyedHostRule {

    private static final String[] FILES = {"/shell.php", "/cmd.php", "/webshell.php", "/cmd.jsp", "/shell.jsp", "/cmd.aspx"};
    private static final String[] PARAMS = {"cmd", "c", "pass"};

    public WebShellCanaryRule() {
        super(
                60565,
                "webshellcanary",
                Alert.RISK_HIGH,
                Alert.CONFIDENCE_MEDIUM,
                94,
                20,
                Category.INJECTION,
                "OWASP_2025_A06");
    }

    @Override
    public void scan() {
        if (!CrimsonRulesConfig.ALLOW_WEB_SHELL_CANARIES.get() || Support.level(getAttackStrength()) < 1) {
            return;
        }
        int maxFiles = Support.level(getAttackStrength()) >= 2 ? FILES.length : 2;
        for (int i = 0; i < maxFiles; i++) {
            if (isStop()) return;
            String path = FILES[i];
            String lower = path.toLowerCase(java.util.Locale.ROOT);
            String[][] canaries;
            if (lower.endsWith(".php")) {
                canaries =
                        new String[][] {
                            {"60565/command-echo", "echo "},
                            {"60565/php-eval", "print(\"TOKEN\");"}
                        };
            } else if (lower.endsWith(".asp") || lower.endsWith(".aspx")) {
                canaries =
                        new String[][] {
                            {"60565/command-echo", "echo "},
                            {"60565/asp-eval", "Response.Write(\"TOKEN\")"}
                        };
            } else {
                canaries =
                        new String[][] {
                            {"60565/command-echo", "echo "},
                            {"60565/jsp-eval", "out.print(\"TOKEN\")"}
                        };
            }
            for (String param : PARAMS) {
                if (isStop()) return;
                for (String[] canary : canaries) {
                    if (isStop()) return;
                    String token = Support.randomString(10);
                    String payload = canary[1].replace("TOKEN", token);
                    if (payload.startsWith("echo ")) {
                        payload = "echo " + token;
                    }
                    String encoded =
                            java.net.URLEncoder.encode(
                                    payload, java.nio.charset.StandardCharsets.UTF_8);
                    HttpMessage attack =
                            doRequest(
                                    "GET",
                                    path,
                                    param + "=" + encoded,
                                    null,
                                    null,
                                    null,
                                    true,
                                    false,
                                    false,
                                    false);
                    if (attack != null && executes(attack, token, payload)) {
                        raise(canary[0], path, param, payload, attack);
                        return;
                    }
                    HttpMessage post =
                            doRequest(
                                    "POST",
                                    path,
                                    "",
                                    param + "=" + encoded,
                                    "application/x-www-form-urlencoded",
                                    null,
                                    true,
                                    false,
                                    false,
                                    false);
                    if (post != null && executes(post, token, payload)) {
                        raise(canary[0], path, param, payload, post);
                        return;
                    }
                }
            }
        }
    }

    private static boolean executes(HttpMessage msg, String token, String payload) {
        if (Support.status(msg) != 200) return false;
        return isExecuted(Support.body(msg), token, payload);
    }

    // A page that prints the request, plain or encoded, did not run the command.
    static boolean isExecuted(String body, String token, String payload) {
        String encoded =
                java.net.URLEncoder.encode(payload, java.nio.charset.StandardCharsets.UTF_8);
        String spaces = encoded.replace("+", "%20");
        String escaped = payload.replace("\"", "&quot;");
        return body.contains(token)
                && !body.contains(payload)
                && !body.contains(encoded)
                && !body.contains(spaces)
                && !body.contains(payload.replace(' ', '+'))
                && !body.contains(escaped);
    }

    private void raise(String ref, String path, String param, String payload, HttpMessage msg) {
        Thresholds.raise(
                newAlert()
                        .setAlertRef(ref)
                        .setName(RuleSupport.msg(messageKey() + "alert.name"))
                        .setRisk(Alert.RISK_HIGH)
                        .setConfidence(Alert.CONFIDENCE_MEDIUM)
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setParam(param)
                        .setAttack(path + " " + param + "=" + payload)
                        .setEvidence(RuleSupport.evidenceFor(msg, null, payload))
                        .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                        .setMessage(msg),
                getAlertThreshold());
    }
}
