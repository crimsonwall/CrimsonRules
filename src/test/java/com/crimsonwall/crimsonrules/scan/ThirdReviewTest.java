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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

import com.crimsonwall.crimsonrules.support.Anonymous;
import com.crimsonwall.crimsonrules.support.JetLeakSupport;
import com.crimsonwall.crimsonrules.support.ProbeCache;
import com.crimsonwall.crimsonrules.support.RequestBudget;
import com.crimsonwall.crimsonrules.support.RuleCatalog;
import com.crimsonwall.crimsonrules.support.Seen;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.HostProcess;
import org.parosproxy.paros.core.scanner.Plugin;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.zaproxy.zap.users.User;

/** Regression tests for the third review. No test opens a network connection. */
class ThirdReviewTest {

    private final List<Alert> alerts = new ArrayList<>();
    private HostProcess parent;

    // Records each alert and resets the shared state.
    @BeforeEach
    void setUp() {
        Seen.clear();
        RequestBudget.clear();
        ProbeCache.clear();
        alerts.clear();
        parent =
                mock(
                        HostProcess.class,
                        invocation -> {
                            if ("alertFound".equals(invocation.getMethod().getName())) {
                                alerts.add(invocation.getArgument(0));
                            }
                            return org.mockito.Answers.RETURNS_DEFAULTS.answer(invocation);
                        });
    }

    // Leaves no shared state for the next test.
    @AfterEach
    void tearDown() {
        Seen.clear();
        RequestBudget.clear();
        ProbeCache.clear();
    }

    // Builds a request with a 200 answer.
    private static HttpMessage message(String method, String target, String type, String body) {
        try {
            HttpMessage msg =
                    new HttpMessage(
                            new HttpRequestHeader(
                                    method + " https://crimsonwall.com" + target + " HTTP/1.1"));
            answer(msg, "200 OK", type, body);
            return msg;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    // Sets the response of the message.
    private static void answer(HttpMessage msg, String status, String type, String body) {
        try {
            msg.setResponseHeader(
                    new HttpResponseHeader(
                            "HTTP/1.1 " + status + "\r\nContent-Type: " + type + "\r\n"));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        msg.getResponseBody().setBody(body);
    }

    // This list is the full set of host rules whose finding means "without login".
    @Test
    void forcedUserModeSkipsEveryRuleThatNeedsNoAuthentication() throws Exception {
        Set<String> anonymousRules = new TreeSet<>();
        for (RuleCatalog.RuleInfo info : RuleCatalog.RULES) {
            Class<?> type = Class.forName(info.className());
            if (AbstractCrimsonHostRule.class.isAssignableFrom(type)
                    && ((AbstractCrimsonHostRule) type.getDeclaredConstructor().newInstance())
                            .needsAnonymous()) {
                anonymousRules.add(type.getSimpleName().replaceAll("(Scan)?Rule$", ""));
            }
        }
        assertEquals(
                new TreeSet<>(
                        List.of(
                                "ApacheAxisExposure",
                                "ApiDocsExposure",
                                "ArcadyanCve",
                                "BucketExposure",
                                "ConfluenceSetupRestoreCve",
                                "DockerApi",
                                "ElasticsearchExposure",
                                "F5BigIipCve",
                                "ForgeRockCve",
                                "FortinetCve",
                                "GoAnywhereCve",
                                "GraphQLIntrospection",
                                "H2Console",
                                "IisFormsAuthBypass",
                                "InternalServicesExposure",
                                "IvantiCve",
                                "JenkinsScriptConsole",
                                "JolokiaExposure",
                                "JoomlaCve",
                                "KubernetesApi",
                                "LangflowCve",
                                "OpenfireCve",
                                "PanOsCve",
                                "PrometheusMetrics",
                                "ScreenConnectCve",
                                "SolrAdmin",
                                "SpringActuatorSensitive",
                                "TeamCityBypass",
                                "ViteDevServer",
                                "WebLogicCve",
                                "ZabbixCve")),
                anonymousRules);
    }

    // Runs the Keycloak rule. Returns true when it asked for the Admin REST API.
    private boolean keycloakAsksAdminRest(boolean forced) {
        List<String> paths = new ArrayList<>();
        try (MockedStatic<Anonymous> anonymous = mockStatic(Anonymous.class)) {
            anonymous.when(Anonymous::isForcedUserMode).thenReturn(forced);
            KeycloakSecurityScanRule rule =
                    new KeycloakSecurityScanRule() {
                        @Override
                        protected void sendAndReceive(HttpMessage msg, boolean followRedirects) {
                            paths.add(msg.getRequestHeader().getURI().getEscapedPath());
                            answer(msg, "200 OK", "application/json", "[{\"realm\":\"CW-1\"}]");
                        }
                    };
            rule.init(message("GET", "/", "text/html", "x"), parent);
            rule.scan();
        }
        return paths.contains("/admin/realms");
    }

    @Test
    void keycloakAdminRestNeedsAnAnonymousRequest() {
        assertFalse(keycloakAsksAdminRest(true));
        assertTrue(alerts.isEmpty());
        Seen.clear();
        assertTrue(keycloakAsksAdminRest(false));
        assertEquals(1, alerts.size());
    }

    // Scans one GraphQL POST. The server gives the same data to all callers.
    private void runGraphQl(String header, String value, String data) {
        String response = "{\"data\":" + data + "}";
        GraphQLAccessReflectionRule rule =
                new GraphQLAccessReflectionRule() {
                    @Override
                    protected void sendAndReceive(HttpMessage msg, boolean followRedirects) {
                        boolean query = msg.getRequestBody().toString().contains("me{name}");
                        answer(
                                msg,
                                query ? "200 OK" : "404 Not Found",
                                "application/json",
                                query ? response : "{}");
                    }
                };
        HttpMessage base = message("POST", "/v2/graphql", "application/json", response);
        base.getRequestHeader().setHeader(header, value);
        base.getRequestBody().setBody("{\"query\":\"{me{name}}\"}");
        Seen.clear();
        alerts.clear();
        rule.init(base, parent);
        rule.scan();
    }

    @Test
    void graphQlEmptyResultIsNoFinding() {
        for (String empty :
                new String[] {
                    "{\"myOrders\":[]}",
                    "{\"me\":{\"name\":null,\"__typename\":\"User\"}}",
                    "{\"me\":{\"name\":\"\",\"tags\":[null,{}]}}",
                    "{\"me\":null}"
                }) {
            runGraphQl("Authorization", "Bearer CW-1", empty);
            assertTrue(alerts.isEmpty(), empty);
        }
        for (String full :
                new String[] {
                    "{\"myOrders\":[{\"id\":\"CW-1\"}]}",
                    "{\"orderCount\":0}",
                    "{\"me\":{\"active\":false}}"
                }) {
            runGraphQl("Authorization", "Bearer CW-1", full);
            assertEquals(1, alerts.size(), full);
        }
    }

    @Test
    void graphQlRiskFollowsTheCredential() {
        String data = "{\"products\":[{\"name\":\"crimson-item\"}]}";
        for (String csrf : new String[] {"csrftoken=CW-1", "XSRF-TOKEN=CW-1", "_csrf=CW-1"}) {
            runGraphQl("Cookie", csrf, data);
            assertEquals(Alert.RISK_LOW, alerts.get(0).getRisk(), csrf);
        }
        runGraphQl("Cookie", "csrftoken=CW-1; PHPSESSID=CW-2", data);
        assertEquals(Alert.RISK_MEDIUM, alerts.get(0).getRisk());
        for (String name : new String[] {"Authorization", "X-API-Key", "X-Auth-Token"}) {
            runGraphQl(name, "CW-1", data);
            assertEquals(Alert.RISK_HIGH, alerts.get(0).getRisk(), name);
        }
    }

    @Test
    void jetLeakIgnoresTheResponseBody() {
        String signature = "400 Illegal character 0x0 in state CW <<< CW-jetleak";
        assertFalse(
                JetLeakSupport.isVulnerableResponse(
                        message("GET", "/", "text/html", "<p>" + signature + "</p>")));
        HttpMessage real = message("GET", "/", "text/html", "x");
        answer(real, signature, "text/html", "");
        assertTrue(JetLeakSupport.isVulnerableResponse(real));
        assertTrue(JetLeakSupport.evidence(real).contains("<<<"));
    }

    // A front end can move the signature to the body of the 400 reply.
    @Test
    void jetLeakReadsTheBodyOfABadRequest() throws Exception {
        String signature = "400 Illegal character 0x0 in state CW <<< CW-jetleak";
        HttpMessage moved = message("GET", "/", "text/html", signature);
        moved.getResponseHeader().setStatusCode(400);
        assertTrue(JetLeakSupport.isVulnerableResponse(moved));
        assertTrue(JetLeakSupport.evidence(moved).contains("<<<"));
    }

    // Adds all credential headers to the message.
    private static HttpMessage withCredentials(HttpMessage msg) {
        for (String name :
                new String[] {
                    "Authorization", "Cookie", "Proxy-Authorization", "X-API-Key", "X-Auth-Token"
                }) {
            msg.getRequestHeader().setHeader(name, "CW-secret");
        }
        msg.getRequestHeader().setHeader("X-Crimson-Keep", "CW-1");
        return msg;
    }

    // Checks that the request has no credential and keeps the other headers.
    private static void assertAnonymous(HttpMessage sent) {
        assertFalse(sent.getRequestHeader().toString().contains("CW-secret"));
        assertEquals("CW-1", sent.getRequestHeader().getHeader("X-Crimson-Keep"));
    }

    @Test
    void anonymousHostProbeSendsNoCredentialHeader() {
        List<HttpMessage> sent = new ArrayList<>();
        ViteDevServerScanRule rule =
                new ViteDevServerScanRule() {
                    @Override
                    protected void sendAndReceive(HttpMessage msg, boolean followRedirects) {
                        sent.add(msg);
                    }
                };
        rule.init(withCredentials(message("GET", "/", "text/html", "x")), parent);
        rule.doRequest("GET", "/a", "", null, null, null, true, false, false, false);
        assertAnonymous(sent.get(0));
        // A probe with no strip keeps the credentials.
        rule.doRequest("GET", "/b", "", null, null, null, false, false, false, false);
        assertEquals("CW-secret", sent.get(1).getRequestHeader().getHeader("X-API-Key"));
    }

    @Test
    void idorAnonymousControlSendsNoCredentialHeader() {
        when(parent.getContext()).thenReturn(mock(org.zaproxy.zap.model.Context.class));
        List<HttpMessage> controls = new ArrayList<>();
        User first = mock(User.class);
        User second = mock(User.class);
        IdorRule rule =
                new IdorRule() {
                    @Override
                    protected List<User> contextUsers() {
                        return List.of(first, second);
                    }

                    @Override
                    protected void sendAs(User user, HttpMessage msg) {
                        if (user == null) {
                            controls.add(msg);
                        }
                    }
                };
        HttpMessage base = withCredentials(message("GET", "/invoice?id=abc", "text/html", "CW x"));
        rule.init(base, parent);
        // The setters need a configuration.
        rule.setConfig(new org.zaproxy.zap.utils.ZapXmlConfiguration());
        rule.setAttackStrength(Plugin.AttackStrength.HIGH);
        rule.scan(base, "id", "abc");
        assertAnonymous(controls.get(0));
    }
}
