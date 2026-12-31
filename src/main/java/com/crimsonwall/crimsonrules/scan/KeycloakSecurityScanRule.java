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
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Seen;
import com.crimsonwall.crimsonrules.support.Support;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.json.JSONArray;
import org.json.JSONObject;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/**
 * 60572 - Keycloak realm discovery, unauthenticated admin API and OIDC/CORS
 * configuration checks. Read-only; no credentials, account creation or mutations.
 */
public class KeycloakSecurityScanRule extends AbstractKeyedHostRule {

    private static final Logger LOGGER = LogManager.getLogger(KeycloakSecurityScanRule.class);

    private static final Pattern REALM_REFERENCE =
            Pattern.compile("(?i)/realms/([A-Za-z0-9_.-]+)(?:/|\b)");

    public KeycloakSecurityScanRule() {
        super(
                60572,
                "keycloak",
                Alert.RISK_MEDIUM,
                Alert.CONFIDENCE_MEDIUM,
                306,
                13,
                Category.INFO_GATHER,
                "OWASP_2025_A06");
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        String path;
        try {
            path = base.getRequestHeader().getURI().getPath();
        } catch (Exception e) {
            path = "";
        }
        String realm = null;
        String context = "";
        if (path != null) {
            int idx = path.indexOf("/realms/");
            if (idx >= 0) {
                context = path.substring(0, idx);
                String rest = path.substring(idx + "/realms/".length());
                int slash = rest.indexOf('/');
                String candidate = slash >= 0 ? rest.substring(0, slash) : rest;
                if (!candidate.isBlank() && candidate.matches("[A-Za-z0-9_.-]+")) {
                    realm = candidate;
                }
            } else if (path.startsWith("/auth/")) {
                context = "/auth";
            }
        }
        // Discover non-master realms from the scanned path, response links/HTML or fall back to
        // master. Limit candidates to keep request volume bounded.
        Set<String> realms = new LinkedHashSet<>();
        if (realm != null) {
            realms.add(realm);
        } else {
            realms.add("master");
            String baseText = Support.fullResponse(base);
            Matcher m = REALM_REFERENCE.matcher(baseText);
            while (m.find() && realms.size() < 5) {
                String candidate = m.group(1);
                if (!candidate.isBlank()) {
                    realms.add(candidate);
                }
            }
        }
        List<String> realmBases = new ArrayList<>();
        for (String r : realms) {
            if (!context.isEmpty()) {
                realmBases.add(context + "/realms/" + r);
            } else {
                realmBases.add("/realms/" + r);
                if (realmBases.size() < 10) {
                    realmBases.add("/auth/realms/" + r);
                }
            }
        }
        String workingRealmBase = null;
        for (String rb : realmBases) {
            if (isStop()) return;
            if (checkDiscovery(rb)) {
                workingRealmBase = rb;
                break;
            }
        }
        if (isStop()) return;
        // Admin REST API: unauthenticated access is a finding; 401/403 is normal.
        for (String admin : new String[] {context + "/admin/realms", "/admin/realms", "/auth/admin/realms"}) {
            if (isStop()) return;
            if (checkAdminRest(admin)) {
                break;
            }
        }
        if (isStop()) return;
        // Admin console reachability is informational, not proof of a vulnerability.
        for (String console : new String[] {context + "/admin/master/console/", "/admin/master/console/", "/auth/admin/master/console/"}) {
            if (isStop()) return;
            if (checkAdminConsole(console)) {
                break;
            }
        }
        if (isStop()) return;
        // Only a confirmed Keycloak realm has a Keycloak token endpoint.
        if (workingRealmBase != null) {
            checkTokenCors(workingRealmBase + "/protocol/openid-connect/token");
        }
    }

    private boolean checkDiscovery(String realmBase) {
        HttpMessage msg = doRequest("GET", realmBase + "/.well-known/openid-configuration", "", null, null, null,
                true, false, false, false);
        if (msg == null || Support.status(msg) != 200) {
            return false;
        }
        String body = Support.body(msg);
        if (!body.contains("authorization_endpoint") && !body.contains("issuer")) {
            return false;
        }
        JSONObject json;
        try {
            json = new JSONObject(body);
        } catch (Exception e) {
            return false;
        }
        if (json.has("registration_endpoint") && !json.optString("registration_endpoint", "").isBlank()) {
            raise("60572/dynamic-registration", "Dynamic client registration endpoint advertised", Alert.RISK_LOW,
                    Alert.CONFIDENCE_HIGH, "registration_endpoint=" + json.optString("registration_endpoint"), msg);
        }
        String responseTypes = json.optJSONArray("response_types_supported") == null
                ? ""
                : json.optJSONArray("response_types_supported").toString().toLowerCase(Locale.ROOT);
        if (responseTypes.contains("\"token\"")) {
            raise("60572/implicit-flow", "OIDC implicit flow advertised", Alert.RISK_LOW, Alert.CONFIDENCE_HIGH,
                    "response_types_supported=" + responseTypes, msg);
        }
        String grantTypes = json.optJSONArray("grant_types_supported") == null
                ? ""
                : json.optJSONArray("grant_types_supported").toString().toLowerCase(Locale.ROOT);
        if (grantTypes.contains("\"password\"")) {
            raise("60572/password-grant", "OAuth password grant advertised", Alert.RISK_LOW, Alert.CONFIDENCE_HIGH,
                    "grant_types_supported=" + grantTypes, msg);
        }
        JSONArray pkce = json.optJSONArray("code_challenge_methods_supported");
        if (pkce == null || !pkce.toString().contains("S256")) {
            raise("60572/pkce-not-advertised", "PKCE S256 not advertised", Alert.RISK_LOW, Alert.CONFIDENCE_MEDIUM,
                    "code_challenge_methods_supported=" + (pkce == null ? "missing" : pkce.toString()), msg);
        }
        return isKeycloakIssuer(json.optString("issuer", ""));
    }

    static boolean isKeycloakIssuer(String issuer) {
        return issuer.contains("/realms/");
    }

    private boolean checkAdminRest(String path) {
        // The finding says "without authentication". Forced-user mode cannot show that.
        if (Anonymous.isForcedUserMode()) {
            // Log one warning for each scan.
            if (Seen.first("forced|" + getId() + "|" + System.identityHashCode(getParent()))) {
                LOGGER.warn(
                        "Crimson Rules Keycloak skips the Admin REST check. Forced-user mode is on.");
            }
            return false;
        }
        HttpMessage msg = doRequest("GET", path, "", null, null, null, true, false, false, false);
        if (msg == null || Support.status(msg) != 200) {
            return false;
        }
        String body = Support.body(msg).trim();
        if (!(body.startsWith("[") || body.startsWith("{"))) {
            return false;
        }
        boolean jsonArray = body.startsWith("[");
        int count = -1;
        try {
            if (jsonArray) {
                count = new JSONArray(body).length();
            } else if (body.contains("\"realm\"") || body.contains("\"realms\"")) {
                count = 1;
            }
        } catch (Exception e) {
            count = 1;
        }
        if (count >= 0) {
            raise("60572/admin-rest-unauth", "Keycloak Admin REST API accessible without authentication",
                    Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH,
                    "GET " + path + " returned HTTP 200 JSON" + (count >= 0 ? " (items=" + count + ")" : ""), msg);
            return true;
        }
        return false;
    }

    private boolean checkAdminConsole(String path) {
        HttpMessage msg = doRequest("GET", path, "", null, null, null, true, false, false, false);
        if (msg == null || Support.status(msg) != 200) {
            return false;
        }
        String body = Support.body(msg).toLowerCase(Locale.ROOT);
        if (body.contains("keycloak")
                && (body.contains("administration console")
                        || body.contains("kc-")
                        || body.contains("keycloak.js"))) {
            raise("60572/admin-console", "Keycloak Administration Console reachable",
                    Alert.RISK_INFO, Alert.CONFIDENCE_MEDIUM,
                    "GET " + path + " returned the Keycloak console page", msg);
            return true;
        }
        return false;
    }

    private void checkTokenCors(String tokenPath) {
        String origin = "https://crimsonrules-" + Support.randomString(8) + ".invalid";
        HttpMessage msg = doRequest("OPTIONS", tokenPath, "", null, null,
                Map.of(
                        "Origin", origin,
                        "Access-Control-Request-Method", "POST",
                        "Access-Control-Request-Headers", "authorization,content-type"),
                true, false, false, false);
        if (msg == null) {
            return;
        }
        int st = Support.status(msg);
        if (st != 200 && st != 204) {
            return;
        }
        String headers = Support.headersAndStatus(msg);
        String lower = headers.toLowerCase(Locale.ROOT);
        boolean methodOk =
                lower.contains("access-control-allow-methods")
                        && (lower.contains("post") || lower.contains("*"));
        boolean wildcard = lower.contains("access-control-allow-origin: *");
        boolean reflected = lower.contains("access-control-allow-origin: " + origin.toLowerCase(Locale.ROOT));
        if (methodOk && (wildcard || reflected)) {
            boolean credentials = lower.contains("access-control-allow-credentials: true");
            raise("60572/cors-token", "Keycloak token endpoint allows arbitrary CORS origin",
                    credentials ? Alert.RISK_HIGH : Alert.RISK_MEDIUM, Alert.CONFIDENCE_HIGH,
                    "OPTIONS " + tokenPath + " Origin: " + origin + " -> "
                            + (wildcard ? "Access-Control-Allow-Origin: *" : "origin reflected")
                            + (credentials ? " with credentials" : ""),
                    msg);
        }
    }

    private void raise(String ref, String name, int risk, int confidence, String attack, HttpMessage msg) {
        Thresholds.raise(
                newAlert()
                        .setAlertRef(ref)
                        .setName(name)
                        .setRisk(risk)
                        .setConfidence(confidence)
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setAttack(attack)
                        .setEvidence(RuleSupport.evidenceFor(msg, null, attack))
                        .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                        .setMessage(msg),
                getAlertThreshold());
    }
}
