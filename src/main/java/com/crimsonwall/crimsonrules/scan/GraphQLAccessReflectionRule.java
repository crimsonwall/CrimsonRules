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
import com.crimsonwall.crimsonrules.support.RequestBudget;
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Seen;
import com.crimsonwall.crimsonrules.support.Support;
import java.io.IOException;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;

/**
 * 60571 - detects GraphQL endpoints accessible without authentication and verbose
 * field-name reflection in GraphQL error responses.
 */
public class GraphQLAccessReflectionRule extends AbstractKeyedAppRule {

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

    /** Cookie names that usually carry a login session. */
    private static final Pattern SESSION_NAME =
            Pattern.compile("(?i)sess|sid|auth|token|jwt|login|remember|identity");

    /** Cookie names for CSRF protection. A visitor without a login also gets these cookies. */
    private static final Pattern CSRF_NAME = Pattern.compile("(?i)csrf|xsrf");

    // ZAP calls this for each message. The host checks run one time for each path of a host.
    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        checkBaseQuery();
        String basePath;
        String host;
        try {
            basePath = base.getRequestHeader().getURI().getPath();
            host =
                    base.getRequestHeader().getURI().getScheme()
                            + "://"
                            + base.getRequestHeader().getURI().getAuthority();
        } catch (Exception e) {
            return;
        }
        Set<String> candidates = new LinkedHashSet<>();
        if (basePath != null && basePath.toLowerCase(Locale.ROOT).contains("graphql")) {
            candidates.add(basePath);
        }
        candidates.add("/graphql");
        candidates.add("/api/graphql");
        for (String candidate : candidates) {
            if (isStop()) {
                return;
            }
            if (!Seen.first(scanKey("host|" + host + candidate))) {
                continue;
            }
            if (checkUnauthenticated(candidate)) {
                return;
            }
            if (checkReflection(candidate)) {
                return;
            }
        }
    }

    // A key that is unique for this rule and this scan.
    private String scanKey(String value) {
        return getId() + "|" + System.identityHashCode(getParent()) + "|" + value;
    }

    // Applies the request budget of the host to each probe of this rule.
    @Override
    protected HttpMessage doRequest(
            String method,
            String path,
            String query,
            String body,
            String contentType,
            Map<String, String> headers,
            boolean stripAuth,
            boolean escapedPath,
            boolean relative,
            boolean followRedirects) {
        if (!withinBudget()) {
            return null;
        }
        return super.doRequest(
                method,
                path,
                query,
                body,
                contentType,
                headers,
                stripAuth,
                escapedPath,
                relative,
                followRedirects);
    }

    private boolean withinBudget() {
        try {
            return RequestBudget.tryAcquire(
                    getParent(), getBaseMsg().getRequestHeader().getHostName());
        } catch (Exception e) {
            return true;
        }
    }

    private boolean checkUnauthenticated(String path) {
        // The finding says "no authentication". Forced-user mode cannot show that.
        if (Anonymous.isForcedUserMode()) {
            warnForcedUserMode();
            return false;
        }
        String query = "{\"query\":\"{__typename}\"}";
        HttpMessage attack = doRequest("POST", path, "", query, "application/json", null, true, false, false, false);
        if (!isGraphQLData(attack)) {
            String encoded = URLEncoder.encode("{__typename}", StandardCharsets.UTF_8);
            attack = doRequest("GET", path, "query=" + encoded, null, null, null, true, false, false, false);
        }
        if (!isGraphQLData(attack)) {
            return false;
        }
        // {__typename} is normally public. So this alert is information only.
        raiseAccess("unauth", Alert.RISK_INFO, Alert.CONFIDENCE_MEDIUM, path, attack);
        return true;
    }

    // Sends the GraphQL query of this message without credentials. The same data is a finding.
    private void checkBaseQuery() {
        HttpMessage base = getBaseMsg();
        String method = base.getRequestHeader().getMethod();
        String body = base.getRequestBody().toString();
        String urlQuery = base.getRequestHeader().getURI().getEscapedQuery();
        String path = base.getRequestHeader().getURI().getEscapedPath();
        String request;
        if ("POST".equalsIgnoreCase(method) && isReadQuery(body) && isGraphQLRequest(body)) {
            request = body;
        } else if ("GET".equalsIgnoreCase(method) && isReadUrlQuery(path, urlQuery)) {
            request = urlQuery;
        } else {
            return;
        }
        boolean header = hasCredentialHeader(base);
        boolean sessionCookie = hasSessionCookie(base);
        if (!header && base.getRequestHeader().getHeader(HttpHeader.COOKIE) == null) {
            return;
        }
        JSONObject expected = data(base);
        if (expected == null || !Seen.first(scanKey("data|" + path + "|" + request))) {
            return;
        }
        if (Anonymous.isForcedUserMode()) {
            warnForcedUserMode();
            return;
        }
        HttpMessage replay = getNewMsg();
        RuleSupport.removeCredentials(replay);
        if (!withinBudget()) {
            return;
        }
        try {
            if (!sendExact(replay, false)) {
                return;
            }
        } catch (IOException e) {
            return;
        }
        JSONObject actual = data(replay);
        if (actual == null || !expected.similar(actual)) {
            return;
        }
        // A visitor can also get a session cookie. So a cookie alone gives MEDIUM risk.
        // Other cookies show no login. The data can be public, so the risk is LOW.
        int risk = Alert.RISK_LOW;
        if (header) {
            risk = Alert.RISK_HIGH;
        } else if (sessionCookie) {
            risk = Alert.RISK_MEDIUM;
        }
        raiseAccess(
                "data",
                risk,
                risk == Alert.RISK_LOW ? Alert.CONFIDENCE_LOW : Alert.CONFIDENCE_MEDIUM,
                path,
                replay);
    }

    private void raiseAccess(String kind, int risk, int confidence, String path, HttpMessage msg) {
        boolean exposed = "data".equals(kind);
        Thresholds.raise(
                newAlert()
                        .setAlertRef(exposed ? "60571/unauth-data" : "60571/unauth-query")
                        .setName(RuleSupport.msg(messageKey() + kind + ".name"))
                        .setRisk(risk)
                        .setConfidence(confidence)
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setAttack("Unauthenticated GraphQL request at " + path)
                        .setEvidence(RuleSupport.evidenceFor(msg, null, "data"))
                        .setOtherInfo(RuleSupport.msg(messageKey() + "unauth.otherinfo"))
                        .setMessage(msg),
                getAlertThreshold());
    }

    // Never replay a mutation, because it changes data.
    static boolean isReadQuery(String body) {
        return body.contains("\"query\"") && !body.contains("mutation");
    }

    // A GraphQL POST body has a text field "query" with a selection set.
    private static boolean isGraphQLRequest(String body) {
        try {
            Object query = new JSONObject(body).opt("query");
            return query instanceof String text && text.contains("{");
        } catch (JSONException e) {
            return false;
        }
    }

    // A GraphQL GET has the query in the URL.
    private static boolean isReadUrlQuery(String path, String urlQuery) {
        if (path == null
                || urlQuery == null
                || !path.toLowerCase(Locale.ROOT).contains("graphql")
                || !urlQuery.contains("query=")) {
            return false;
        }
        return !URLDecoder.decode(urlQuery, StandardCharsets.UTF_8).contains("mutation");
    }

    // True when a header other than the cookie header carries an application credential.
    private static boolean hasCredentialHeader(HttpMessage msg) {
        return RuleSupport.CREDENTIAL_HEADERS.stream()
                // The proxy credential does not log in to the application.
                .filter(n -> !HttpHeader.COOKIE.equals(n) && !"Proxy-Authorization".equals(n))
                .anyMatch(n -> msg.getRequestHeader().getHeader(n) != null);
    }

    // True when a cookie name looks like a login session. CSRF cookies do not count.
    private static boolean hasSessionCookie(HttpMessage msg) {
        return msg.getRequestHeader().getCookieParams().stream()
                .map(c -> c.getName())
                .anyMatch(
                        n -> SESSION_NAME.matcher(n).find() && !CSRF_NAME.matcher(n).find());
    }

    // True when the value holds data. Null, empty text and empty lists are not data.
    private static boolean hasLeafValue(Object value) {
        if (value instanceof JSONObject object) {
            // The type name is not data of the user.
            return object.keySet().stream()
                    .anyMatch(k -> !"__typename".equals(k) && hasLeafValue(object.opt(k)));
        }
        if (value instanceof JSONArray array) {
            for (int i = 0; i < array.length(); i++) {
                if (hasLeafValue(array.opt(i))) {
                    return true;
                }
            }
            return false;
        }
        // The numbers zero and false are data.
        return value != null && !JSONObject.NULL.equals(value) && !"".equals(value);
    }

    // The "data" object of a good answer. Ignores request ids and timestamps next to it.
    private static JSONObject data(HttpMessage msg) {
        if (Support.status(msg) != 200) {
            return null;
        }
        try {
            JSONObject answer = new JSONObject(Support.body(msg));
            JSONObject data = answer.optJSONObject("data");
            if (answer.has("errors") || data == null) {
                return null;
            }
            return hasLeafValue(data) ? data : null;
        } catch (JSONException e) {
            return null;
        }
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
        Thresholds.raise(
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
                        .setMessage(attack),
                getAlertThreshold());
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
