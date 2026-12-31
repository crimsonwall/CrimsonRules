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
import com.crimsonwall.crimsonrules.support.Anonymous;
import com.crimsonwall.crimsonrules.support.JwtSupport;
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Support;
import java.util.List;
import java.util.Locale;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpHeaderField;
import org.parosproxy.paros.network.HttpMessage;

/** 60574 - active check whether a protected endpoint accepts an unsigned alg:none JWT. */
public class JwtNullSignatureScanRule extends AbstractKeyedAppRule {

    public JwtNullSignatureScanRule() {
        super(
                60574,
                "jwt",
                Alert.RISK_HIGH,
                Alert.CONFIDENCE_HIGH,
                347,
                15,
                Category.MISC,
                "OWASP_2025_A07");
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        // The token tests need exact credentials. Forced-user mode puts the session back.
        if (Anonymous.isForcedUserMode()) {
            warnForcedUserMode();
            return;
        }
        String method = base.getRequestHeader().getMethod();
        if (!"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)) {
            return;
        }
        int baseStatus = Support.status(base);
        if (baseStatus < 200 || baseStatus >= 300) {
            return;
        }
        String requestText = requestText(base);
        List<String> tokens = JwtSupport.findTokens(requestText);
        int tested = 0;
        for (String token : tokens) {
            if (isStop() || tested >= 2) {
                return;
            }
            if (JwtSupport.header(token) == null) {
                continue;
            }
            tested++;
            String baseBody = Support.compact(Support.body(base));
            // Control: removing the token should fail/differ; otherwise the endpoint is public
            // and an alg:none success would not prove JWT verification bypass.
            HttpMessage unauthenticated = getNewMsg();
            replaceToken(unauthenticated, token, "");
            try {
                sendExact(unauthenticated, false);
            } catch (Exception e) {
                continue;
            }
            if (Support.status(unauthenticated) == baseStatus
                    && similar(baseBody, Support.compact(Support.body(unauthenticated)))) {
                continue;
            }
            String[][] variants = {
                {"none", "false"},
                {"NONE", "false"},
                {"none", "true"}
            };
            for (String[] variant : variants) {
                if (isStop()) {
                    return;
                }
                String mutated =
                        JwtSupport.withAlg(token, variant[0], Boolean.parseBoolean(variant[1]));
                if (mutated == null) {
                    continue;
                }
                HttpMessage attack = getNewMsg();
                replaceToken(attack, token, mutated);
                try {
                    sendExact(attack, false);
                } catch (Exception e) {
                    continue;
                }
                int st = Support.status(attack);
                String body = Support.compact(Support.body(attack));
                String lower = body.toLowerCase(Locale.ROOT);
                boolean authError = lower.contains("unauthorized")
                        || lower.contains("forbidden")
                        || lower.contains("invalid token")
                        || lower.contains("signature")
                        || lower.contains("login");
                if (st >= 200 && st < 300 && st == baseStatus && !authError
                        && similar(baseBody, body)) {
                    Thresholds.raise(
                            newAlert()
                                    .setAlertRef("60574/alg-none")
                                    .setName(RuleSupport.msg(messageKey() + "alert.name"))
                                    .setRisk(Alert.RISK_HIGH)
                                    .setConfidence(Alert.CONFIDENCE_HIGH)
                                    .setDescription(getDescription())
                                    .setSolution(getSolution())
                                    .setReference(getReference())
                                    .setCweId(getCweId())
                                    .setWascId(getWascId())
                                    .setTags(getAlertTags())
                                    .setAttack("JWT alg=" + variant[0] + " signature="
                                            + ("false".equals(variant[1]) ? "empty" : "preserved"))
                                    .setEvidence(
                                            "Protected response accepted with unsigned token; status "
                                                    + st
                                                    + ", token "
                                                    + JwtSupport.redact(mutated))
                                    .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                                    .setMessage(attack),
                            getAlertThreshold());
                    return;
                }
            }
        }
    }

    private static String requestText(HttpMessage msg) {
        StringBuilder sb = new StringBuilder();
        for (HttpHeaderField h : msg.getRequestHeader().getHeaders()) {
            sb.append(h.getName()).append(": ").append(h.getValue()).append('\n');
        }
        try {
            sb.append(msg.getRequestHeader().getURI().getEscapedQuery()).append('\n');
        } catch (Exception ignored) {
        }
        if (msg.getRequestBody() != null) {
            sb.append(msg.getRequestBody().toString());
        }
        return sb.toString();
    }

    private static void replaceToken(HttpMessage msg, String token, String replacement) {
        for (HttpHeaderField h : msg.getRequestHeader().getHeaders()) {
            if (h.getName() == null || h.getValue() == null) {
                continue;
            }
            if (h.getValue().contains(token)) {
                msg.getRequestHeader().setHeader(h.getName(), h.getValue().replace(token, replacement));
            }
        }
        try {
            String query = msg.getRequestHeader().getURI().getEscapedQuery();
            if (query != null && query.contains(token)) {
                msg.getRequestHeader().getURI().setEscapedQuery(query.replace(token, replacement));
            }
        } catch (Exception ignored) {
        }
        String body = msg.getRequestBody() == null ? "" : msg.getRequestBody().toString();
        if (body.contains(token)) {
            msg.getRequestBody().setBody(body.replace(token, replacement));
            msg.getRequestHeader().setContentLength(msg.getRequestBody().length());
        }
    }

    private static boolean similar(String a, String b) {
        if (a.equals(b)) {
            return true;
        }
        if (a.isEmpty() || b.isEmpty()) {
            return false;
        }
        int max = Math.max(a.length(), b.length());
        return Math.abs(a.length() - b.length()) / (double) max <= 0.20;
    }
}
