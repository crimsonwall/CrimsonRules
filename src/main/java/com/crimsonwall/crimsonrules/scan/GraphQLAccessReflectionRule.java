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

import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Support;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;

/**
 * 60571 - detects GraphQL endpoints accessible without authentication and verbose
 * field-name reflection in GraphQL error responses.
 */
public class GraphQLAccessReflectionRule extends AbstractKeyedHostRule {

    public GraphQLAccessReflectionRule() {
        super(
                60571,
                "graphqlaccess",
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
        String basePath;
        try {
            basePath = base.getRequestHeader().getURI().getPath();
        } catch (Exception e) {
            basePath = "";
        }
        Set<String> candidates = new LinkedHashSet<>();
        if (basePath != null && basePath.toLowerCase(Locale.ROOT).contains("graphql")) {
            candidates.add(basePath);
        }
        candidates.add("/graphql");
        candidates.add("/api/graphql");
        boolean hasAuth = base.getRequestHeader().getHeader(HttpHeader.COOKIE) != null
                || base.getRequestHeader().getHeader(HttpHeader.AUTHORIZATION) != null;
        for (String candidate : candidates) {
            if (isStop()) {
                return;
            }
            if (checkUnauthenticated(candidate, hasAuth)) {
                return;
            }
            if (checkReflection(candidate)) {
                return;
            }
        }
    }

    private boolean checkUnauthenticated(String path, boolean baseHadAuth) {
        String query = "{\"query\":\"{__typename}\"}";
        HttpMessage attack = doRequest("POST", path, "", query, "application/json", null, true, false, false, false);
        if (!isGraphQLData(attack)) {
            String encoded = URLEncoder.encode("{__typename}", StandardCharsets.UTF_8);
            attack = doRequest("GET", path, "query=" + encoded, null, null, null, true, false, false, false);
        }
        if (!isGraphQLData(attack)) {
            return false;
        }
        // {__typename} is normally public. Only protected data without credentials is a finding.
        HttpMessage data = baseHadAuth ? replayBaseQuery(path) : null;
        boolean exposed = data != null;
        if (exposed) {
            attack = data;
        }
        newAlert()
                .setAlertRef(exposed ? "60571/unauth-data" : "60571/unauth-query")
                .setName(RuleSupport.msg(messageKey() + (exposed ? "data.name" : "unauth.name")))
                .setRisk(exposed ? Alert.RISK_HIGH : Alert.RISK_INFO)
                .setConfidence(Alert.CONFIDENCE_MEDIUM)
                .setDescription(getDescription())
                .setSolution(getSolution())
                .setReference(getReference())
                .setCweId(getCweId())
                .setWascId(getWascId())
                .setTags(getAlertTags())
                .setAttack("Unauthenticated GraphQL request at " + path)
                .setEvidence(RuleSupport.evidenceFor(attack, null, "data"))
                .setOtherInfo(RuleSupport.msg(messageKey() + "unauth.otherinfo"))
                .setMessage(attack)
                .raise();
        return true;
    }

    // Sends the original query without credentials. Returns it when it gives the same data.
    private HttpMessage replayBaseQuery(String path) {
        HttpMessage base = getBaseMsg();
        String body = base.getRequestBody().toString();
        if (!path.equals(base.getRequestHeader().getURI().getEscapedPath())
                || !isReadQuery(body)
                || Support.status(base) != 200) {
            return null;
        }
        HttpMessage replay =
                doRequest("POST", path, "", body, "application/json", null, true, false, false, false);
        if (replay == null
                || Support.status(replay) != 200
                || Support.body(replay).contains("\"errors\"")
                || !Support.compact(Support.body(replay))
                        .equals(Support.compact(Support.body(base)))) {
            return null;
        }
        return replay;
    }

    // Never replay a mutation, because it changes data.
    static boolean isReadQuery(String body) {
        return body.contains("\"query\"") && !body.contains("mutation");
    }

    private boolean checkReflection(String path) {
        String marker = "crimsonrules_" + Support.randomString(8);
        String query = "{\"query\":\"{" + marker + "}\"}";
        HttpMessage attack = doRequest("POST", path, "", query, "application/json", null, true, false, false, false);
        if (attack == null) {
            String encoded = URLEncoder.encode("{" + marker + "}", StandardCharsets.UTF_8);
            attack = doRequest("GET", path, "query=" + encoded, null, null, null, true, false, false, false);
        }
        if (attack == null || !Support.body(attack).contains(marker)) {
            return false;
        }
        String body = Support.body(attack);
        boolean html = Support.contentType(attack).contains("html");
        newAlert()
                .setAlertRef("60571/field-reflection")
                .setName(RuleSupport.msg(messageKey() + "reflection.name"))
                .setRisk(Alert.RISK_LOW)
                .setConfidence(Alert.CONFIDENCE_HIGH)
                .setDescription(getDescription())
                .setSolution(getSolution())
                .setReference(getReference())
                .setCweId(209)
                .setWascId(13)
                .setTags(getAlertTags())
                .setAttack("GraphQL invalid field marker: " + marker)
                .setEvidence(RuleSupport.evidenceFor(attack, null, marker))
                .setOtherInfo(
                        RuleSupport.msg(
                                messageKey() + (html ? "reflection.html.otherinfo" : "reflection.otherinfo")))
                .setMessage(attack)
                .raise();
        return true;
    }

    private static boolean isGraphQLData(HttpMessage msg) {
        if (msg == null || Support.status(msg) != 200) {
            return false;
        }
        String contentType = Support.contentType(msg);
        String body = Support.body(msg);
        return contentType.contains("json")
                && body.contains("\"data\"")
                && body.contains("__typename");
    }
}
