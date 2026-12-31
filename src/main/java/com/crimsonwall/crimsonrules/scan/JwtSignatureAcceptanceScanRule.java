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
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpHeaderField;
import org.parosproxy.paros.network.HttpMessage;

/**
 * 60575 - active check whether a protected endpoint accepts a null token or a JWT with a tampered
 * (invalid) signature. Read-only GET/HEAD only, with an unauthenticated control request.
 */
public class JwtSignatureAcceptanceScanRule extends AbstractKeyedAppRule {

    private static final String NULL_TOKEN = "null";

    public JwtSignatureAcceptanceScanRule() {
        super(
                60575,
                "jwtinvalid",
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
        String baseBody = Support.compact(Support.body(base));
        List<String> tokens = JwtSupport.findTokens(requestText(base));
        int tested = 0;
        for (String token : tokens) {
            if (isStop() || tested >= 2) {
                return;
            }
            if (JwtSupport.header(token) == null) {
                continue;
            }
            tested++;
            // Control: removing the token must fail/differ, proving the endpoint is protected and
            // that a candidate success reflects a JWT verification weakness rather than public
            // access.
            HttpMessage control = getNewMsg();
            replaceToken(control, token, "");
            try {
                sendExact(control, false);
            } catch (Exception e) {
                continue;
            }
            if (isAccepted(baseStatus, baseBody, control)) {
                continue;
            }
            String tampered = JwtSupport.tamperSignature(token);
            if (tampered != null) {
                checkVariant(base, baseStatus, baseBody, token, tampered,
                        "60575/invalid-signature", "JWT invalid-signature");
            }
            if (isStop()) {
                return;
            }
            checkVariant(base, baseStatus, baseBody, token, NULL_TOKEN,
                    "60575/null-token", "null JWT/token");
            if (isStop()) {
                return;
            }
        }
    }

    private void checkVariant(
            HttpMessage base,
            int baseStatus,
            String baseBody,
            String original,
            String replacement,
            String ref,
            String label) {
        HttpMessage attack = getNewMsg();
        replaceToken(attack, original, replacement);
        try {
            sendExact(attack, false);
        } catch (Exception e) {
            return;
        }
        if (!isAccepted(baseStatus, baseBody, attack)) {
            return;
        }
        Thresholds.raise(
                newAlert()
                        .setAlertRef(ref)
                        .setName(RuleSupport.msg(messageKey() + "alert.name"))
                        .setRisk(Alert.RISK_HIGH)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setAttack(
                                label
                                        + " accepted with replacement: "
                                        + (replacement.equals(NULL_TOKEN)
                                                ? replacement
                                                : JwtSupport.redact(replacement)))
                        .setEvidence(
                                "Protected response accepted with "
                                        + label
                                        + "; status "
                                        + Support.status(attack)
                                        + ", original token "
                                        + JwtSupport.redact(original)
                                        + (replacement.equals(NULL_TOKEN)
                                                ? ""
                                                : ", tampered token " + JwtSupport.redact(replacement)))
                        .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                        .setMessage(attack),
                getAlertThreshold());
    }

    private static boolean isAccepted(int baseStatus, String baseBody, HttpMessage msg) {
        int status = Support.status(msg);
        if (status < 200 || status >= 300) {
            return false;
        }
        String body = Support.compact(Support.body(msg));
        if (JwtSupport.looksLikeAuthError(body)) {
            return false;
        }
        return status == baseStatus && JwtSupport.similarBody(baseBody, body);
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
                msg.getRequestHeader()
                        .setHeader(h.getName(), h.getValue().replace(token, replacement));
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
}
