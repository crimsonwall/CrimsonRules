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
import org.json.JSONObject;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/**
 * 60573 - detects legacy IdentityServer4-style OIDC servers from their discovery
 * metadata. Read-only and version-banner free.
 */
public class IdentityServer4ScanRule extends AbstractKeyedHostRule {

    private static final String[] MODERN_FIELDS = {
        "pushed_authorization_request_endpoint",
        "require_pushed_authorization_requests",
        "dpop_signing_alg_values_supported",
        "authorization_response_iss_parameter_supported",
        "backchannel_authentication_endpoint"
    };

    public IdentityServer4ScanRule() {
        super(
                60573,
                "identityserver4",
                Alert.RISK_MEDIUM,
                Alert.CONFIDENCE_LOW,
                1104,
                13,
                Category.INFO_GATHER,
                "OWASP_2025_A03");
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        String dir = RuleSupport.baseDir(base);
        java.util.LinkedHashSet<String> paths = new java.util.LinkedHashSet<>();
        paths.add("/.well-known/openid-configuration");
        if (!"/".equals(dir)) {
            paths.add(dir + ".well-known/openid-configuration");
        }
        for (String path : paths) {
            if (isStop()) {
                return;
            }
            HttpMessage msg = doRequest("GET", path, "", null, null, null, true, false, false, false);
            if (msg == null || Support.status(msg) != 200) {
                continue;
            }
            String body = Support.body(msg);
            if (!body.contains("authorization_endpoint") || !body.contains("token_endpoint")) {
                continue;
            }
            JSONObject json;
            try {
                json = new JSONObject(body);
            } catch (Exception e) {
                continue;
            }
            String auth = json.optString("authorization_endpoint", "");
            String token = json.optString("token_endpoint", "");
            String check = json.optString("check_session_iframe", "");
            String revoke = json.optString("revocation_endpoint", "");
            String introspect = json.optString("introspection_endpoint", "");
            String endSession = json.optString("end_session_endpoint", "");
            boolean lineage =
                    auth.toLowerCase(Locale.ROOT).contains("/connect/authorize")
                            || token.toLowerCase(Locale.ROOT).contains("/connect/token")
                            || check.toLowerCase(Locale.ROOT).contains("/connect/checksession")
                            || revoke.toLowerCase(Locale.ROOT).contains("/connect/revocation")
                            || introspect.toLowerCase(Locale.ROOT).contains("/connect/introspect")
                            || endSession.toLowerCase(Locale.ROOT).contains("/connect/endsession");
            if (!lineage) {
                continue;
            }
            boolean modern = false;
            StringBuilder modernFields = new StringBuilder();
            for (String field : MODERN_FIELDS) {
                if (json.has(field)) {
                    modern = true;
                    if (modernFields.length() > 0) modernFields.append(", ");
                    modernFields.append(field);
                }
            }
            boolean pkce = json.optJSONArray("code_challenge_methods_supported") != null
                    && json.optJSONArray("code_challenge_methods_supported").toString().contains("S256");
            if (modern) {
                Thresholds.raise(
                        newAlert()
                                .setAlertRef("60573/identityserver-modern")
                                .setName(RuleSupport.msg(messageKey() + "modern.name"))
                                .setRisk(Alert.RISK_INFO)
                                .setConfidence(Alert.CONFIDENCE_LOW)
                                .setDescription(getDescription())
                                .setSolution(getSolution())
                                .setReference(getReference())
                                .setCweId(getCweId())
                                .setWascId(getWascId())
                                .setTags(getAlertTags())
                                .setAttack("OIDC discovery at " + path)
                                .setEvidence("modern metadata: " + modernFields)
                                .setOtherInfo(RuleSupport.msg(messageKey() + "modern.otherinfo"))
                                .setMessage(msg),
                        getAlertThreshold());
            } else {
                Thresholds.raise(
                        newAlert()
                                .setAlertRef("60573/legacy-identityserver")
                                .setName(RuleSupport.msg(messageKey() + "legacy.name"))
                                .setRisk(Alert.RISK_MEDIUM)
                                .setConfidence(Alert.CONFIDENCE_LOW)
                                .setDescription(getDescription())
                                .setSolution(getSolution())
                                .setReference(getReference())
                                .setCweId(getCweId())
                                .setWascId(getWascId())
                                .setTags(getAlertTags())
                                .setAttack("OIDC discovery at " + path)
                                .setEvidence(
                                        "IdentityServer /connect endpoints in discovery metadata; modern Duende fields absent (OpenIddict also uses /connect);  PKCE S256 advertised="
                                                + pkce)
                                .setOtherInfo(RuleSupport.msg(messageKey() + "legacy.otherinfo"))
                                .setMessage(msg),
                        getAlertThreshold());
            }
            return;
        }
    }
}
