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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.crimsonwall.crimsonrules.config.CrimsonRulesConfig;
import com.crimsonwall.crimsonrules.support.Anonymous;
import com.crimsonwall.crimsonrules.support.JwtSupport;
import com.crimsonwall.crimsonrules.support.RequestBudget;
import com.crimsonwall.crimsonrules.support.RuleDefinitions;
import com.crimsonwall.crimsonrules.support.RuleDefinitions.Probe;
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Seen;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.HostProcess;
import org.parosproxy.paros.core.scanner.Plugin;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.users.User;

/** Regression tests for the second review. No test opens a network connection. */
class SecondReviewTest {

    private final List<Alert> alerts = new ArrayList<>();
    private HostProcess parent;

    @BeforeEach
    void setUp() {
        Seen.clear();
        RequestBudget.clear();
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

    @AfterEach
    void tearDown() {
        Seen.clear();
        RequestBudget.clear();
    }

    private static HttpMessage message(String method, String target, String type, String body) {
        try {
            HttpMessage msg =
                    new HttpMessage(
                            new HttpRequestHeader(
                                    method + " https://crimsonwall.com" + target + " HTTP/1.1"));
            answer(msg, 200, type, body);
            return msg;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static void answer(HttpMessage msg, int status, String type, String body) {
        try {
            msg.setResponseHeader(
                    new HttpResponseHeader(
                            "HTTP/1.1 " + status + " X\r\nContent-Type: " + type + "\r\n"));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        msg.getResponseBody().setBody(body);
    }

    // Routing of a vulnerable server for a probe. The flaw decides which requests answer.
    private static boolean flawAnswers(Probe probe, String path, String query) {
        return switch (probe.ref()) {
            case "teamcity-27198" -> query.contains(";.jsp");
            case "1709" -> path.startsWith("/SetupWizard.aspx/");
            case "0012" -> path.startsWith("/php/ztp_gate.php/");
            default -> path.equals(probe.path()) || path.endsWith(probe.path());
        };
    }

    @Test
    void everyControlledProbeStillReportsAVulnerableServer() {
        List<String> dropped = new ArrayList<>();
        for (RuleDefinitions.RuleDef def : RuleDefinitions.all().values()) {
            for (Probe p : def.probes()) {
                if (p.bodyRegex() == null) {
                    continue;
                }
                String query = p.query() == null ? "" : p.query();
                AbstractCrimsonHostRule rule =
                        new ViteDevServerScanRule() {
                            @Override
                            protected HttpMessage doRequest(
                                    String method,
                                    String path,
                                    String q,
                                    String body,
                                    String contentType,
                                    Map<String, String> headers,
                                    boolean stripAuth,
                                    boolean escapedPath,
                                    boolean relative,
                                    boolean followRedirects,
                                    boolean useCache) {
                                HttpMessage msg = message("GET", "/", "text/plain", "miss");
                                if (flawAnswers(p, path, q)) {
                                    msg.getResponseBody().setBody("CW-hit");
                                }
                                return msg;
                            }
                        };
                HttpMessage hit = message(p.method(), "/", "text/plain", "CW-hit");
                try {
                    hit.getRequestHeader().getURI().setEscapedPath(p.path());
                    hit.getRequestHeader().getURI().setEscapedQuery(query);
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
                if (rule.matchesRandomPath(
                        hit,
                        p.controlPath(),
                        p.controlQuery(),
                        p.headers(),
                        p.stripAuth(),
                        p.followRedirects(),
                        other -> other.getResponseBody().toString().contains("CW-hit"))) {
                    dropped.add(def.key() + "/" + p.ref());
                }
            }
        }
        assertEquals(List.of(), dropped);
    }

    // A rule that sends to a fake server through the real request path.
    private static class FakeServerRule extends NginxSurfaceScanRule {
        private final Function<HttpMessage, String> server;
        int sent;

        FakeServerRule(Function<HttpMessage, String> server) {
            this.server = server;
        }

        @Override
        protected void sendAndReceive(HttpMessage msg, boolean followRedirects) {
            sent++;
            answer(msg, 200, "text/plain", server.apply(msg));
        }
    }

    @Test
    void hitOnTheLastRequestOfTheBudgetIsStillReported() {
        int before = CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.get();
        CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.set(1);
        try {
            FakeServerRule rule =
                    new FakeServerRule(
                            m ->
                                    m.getRequestHeader().getURI().getEscapedPath().equals("/a")
                                            ? "CW-hit"
                                            : "miss");
            rule.init(message("GET", "/", "text/html", "x"), parent);
            HttpMessage hit =
                    rule.doRequest("GET", "/a", "", null, null, null, true, false, false, false);
            assertFalse(
                    rule.matchesRandomPath(
                            hit, m -> m.getResponseBody().toString().contains("CW-hit")));
            assertEquals(2, rule.sent);
        } finally {
            CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.set(before);
        }
    }

    @Test
    void forcedUserModeSkipsOnlyChecksThatNeedNoAuthentication() {
        try (MockedStatic<Anonymous> anonymous = mockStatic(Anonymous.class)) {
            anonymous.when(Anonymous::isForcedUserMode).thenReturn(true);
            FakeServerRule plain = new FakeServerRule(m -> "ok");
            plain.init(message("GET", "/", "text/html", "x"), parent);
            assertNotNull(
                    plain.doRequest("GET", "/a", "", null, null, null, true, false, false, false));
            assertEquals(1, plain.sent);
            FakeServerRule strict =
                    new FakeServerRule(m -> "ok") {
                        @Override
                        protected boolean needsAnonymous() {
                            return true;
                        }
                    };
            strict.init(message("GET", "/", "text/html", "x"), parent);
            assertNull(
                    strict.doRequest("GET", "/a", "", null, null, null, true, false, false, false));
            assertEquals(0, strict.sent);
        }
        assertTrue(new TeamCityBypassScanRule().needsAnonymous());
    }

    @Test
    void anonymousSendKeepsTheScanSettings() throws Exception {
        IdorRule plugin = new IdorRule();
        plugin.setDelayInMs(200);
        HttpMessage msg = message("GET", "/", "text/html", "x");
        try (MockedConstruction<HttpSender> senders = mockConstruction(HttpSender.class)) {
            long start = System.nanoTime();
            Anonymous.send(plugin, parent, msg, null, false);
            assertTrue(System.nanoTime() - start >= 150_000_000L);
            HttpSender sender = senders.constructed().get(0);
            verify(sender).setUseCookies(false);
            verify(sender).setUser(null);
            verify(sender).sendAndReceive(msg, false);
        }
        verify(parent).notifyNewMessage(plugin, msg);
    }

    private static User user(int id, String session) {
        User user = mock(User.class);
        when(user.getId()).thenReturn(id);
        when(user.getAuthenticatedSession())
                .thenReturn(mock(org.zaproxy.zap.session.WebSession.class));
        org.mockito.Mockito.doAnswer(
                        i -> {
                            HttpMessage m = i.getArgument(0);
                            m.getRequestHeader().setHeader("Cookie", "sid=" + session);
                            return null;
                        })
                .when(user)
                .processMessageToMatchAuthenticatedSession(any());
        return user;
    }

    // Runs the cross-user check. Sessions in "allowed" can read the page.
    private void runIdor(List<User> users, List<String> allowed) {
        when(parent.getContext()).thenReturn(mock(org.zaproxy.zap.model.Context.class));
        IdorRule rule =
                new IdorRule() {
                    @Override
                    protected List<User> contextUsers() {
                        return users;
                    }

                    @Override
                    protected void sendAs(User user, HttpMessage msg) {
                        String cookie = msg.getRequestHeader().getHeader("Cookie");
                        boolean ok = cookie != null && allowed.contains(cookie);
                        answer(
                                msg,
                                ok ? 200 : 403,
                                "text/html",
                                ok ? "CW private invoice for crimson-alice" : "forbidden");
                    }
                };
        HttpMessage base =
                message("GET", "/invoice?id=abc", "text/html", "CW private invoice for crimson-alice");
        base.getRequestHeader().setHeader("Cookie", "sid=old-session");
        rule.init(base, parent);
        // The setters need a configuration.
        rule.setConfig(new org.zaproxy.zap.utils.ZapXmlConfiguration());
        rule.setAttackStrength(Plugin.AttackStrength.HIGH);
        rule.scan(base, "id", "abc");
    }

    @Test
    void idorNeedsTwoDifferentIdentities() {
        runIdor(List.of(user(1, "a"), user(2, "b")), List.of("sid=a"));
        assertTrue(alerts.isEmpty());
        Seen.clear();
        runIdor(List.of(user(1, "a"), user(2, "a")), List.of("sid=a"));
        assertTrue(alerts.isEmpty());
        Seen.clear();
        runIdor(List.of(user(1, "a"), user(2, "b")), List.of("sid=a", "sid=b"));
        assertEquals(1, alerts.size());
    }

    private static final String DATA = "{\"data\":{\"me\":{\"name\":\"crimson-alice\"}}";

    // Scans one GraphQL POST. The server answers anonymous and logged-in requests alike.
    private void runGraphQl(String cookie) {
        GraphQLAccessReflectionRule rule =
                new GraphQLAccessReflectionRule() {
                    @Override
                    protected void sendAndReceive(HttpMessage msg, boolean followRedirects) {
                        boolean query = msg.getRequestBody().toString().contains("me{name}");
                        answer(
                                msg,
                                query ? 200 : 404,
                                "application/json",
                                query ? DATA + ",\"extensions\":{\"requestId\":\"CW-2\"}}" : "{}");
                    }
                };
        HttpMessage base =
                message(
                        "POST",
                        "/v2/graphql",
                        "application/json",
                        DATA + ",\"extensions\":{\"requestId\":\"CW-1\"}}");
        base.getRequestHeader().setHeader("Cookie", cookie);
        base.getRequestBody().setBody("{\"query\":\"{me{name}}\"}");
        rule.init(base, parent);
        rule.scan();
    }

    @Test
    void graphQlReplayFindsDataAndRatesTheCredential() {
        runGraphQl("JSESSIONID=CW-1");
        assertEquals(1, alerts.size());
        // A visitor can also get a session cookie. So a cookie alone is not HIGH.
        assertEquals(Alert.RISK_MEDIUM, alerts.get(0).getRisk());
        alerts.clear();
        Seen.clear();
        runGraphQl("crimson_theme=dark");
        assertEquals(Alert.RISK_LOW, alerts.get(0).getRisk());
    }

    @Test
    void hostPathConfusionReportsOnlyARealDifference() {
        for (boolean vulnerable : new boolean[] {false, true}) {
            alerts.clear();
            HostPathConfusionRule rule =
                    new HostPathConfusionRule() {
                        @Override
                        protected void sendAndReceive(HttpMessage msg, boolean followRedirects) {
                            boolean bad = msg.getUserObject() != null;
                            answer(
                                    msg,
                                    200,
                                    "text/html",
                                    bad && vulnerable
                                            ? "CW admin page ".repeat(20)
                                            : "public");
                        }
                    };
            HttpMessage base = message("GET", "/", "text/html", "public");
            base.getRequestHeader().setHeader("Host", "crimsonwall.com");
            rule.init(base, parent);
            rule.scan();
            assertEquals(vulnerable ? 1 : 0, alerts.size());
        }
    }

    @Test
    void keycloakTokenCorsNeedsAKeycloakRealm() {
        for (String issuer : new String[] {"https://crimsonwall.com/oidc", "https://crimsonwall.com/realms/master"}) {
            List<String> methods = new ArrayList<>();
            KeycloakSecurityScanRule rule =
                    new KeycloakSecurityScanRule() {
                        @Override
                        protected void sendAndReceive(HttpMessage msg, boolean followRedirects) {
                            methods.add(msg.getRequestHeader().getMethod());
                            answer(msg, 200, "application/json", "{\"issuer\":\"" + issuer + "\"}");
                        }
                    };
            rule.init(message("GET", "/", "text/html", "x"), parent);
            rule.scan();
            assertEquals(issuer.contains("/realms/"), methods.contains("OPTIONS"));
        }
    }

    @Test
    void reflectedPayloadRaisesNoCloudMetadataAlert() {
        CloudMetadataSsrfRule rule =
                new CloudMetadataSsrfRule() {
                    @Override
                    protected HttpMessage sendParam(String param, String value) {
                        return message("GET", "/", "text/html", "You asked for " + value);
                    }
                };
        HttpMessage base = message("GET", "/?url=a", "text/html", "x");
        rule.init(base, parent);
        rule.scan(base, "url", "a");
        assertTrue(alerts.isEmpty());
    }

    @Test
    void jwtSearchFindsEncodedPrefixesAndLongHeaders() {
        String token = "eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.c2ln";
        assertEquals(List.of(token), JwtSupport.findTokens("Bearer%20" + token));
        assertEquals(List.of(token), JwtSupport.findTokens("s%3A" + token));
        String big = "eyJ" + "a".repeat(6000) + ".eyJhIjoxfQ.c2ln";
        assertEquals(List.of(big), JwtSupport.findTokens("t=" + big));
    }

    @Test
    void passwdPatternNeedsAPasswdLine() {
        Pattern p = RuleDefinitions.get("coldfusion").probes().get(0).bodyRegex();
        assertTrue(p.matcher("\n\t root:x:0:0:root:/root:/bin/sh").find());
        assertFalse(p.matcher("root: a long sentence that ends much later in the line :0:0:".repeat(2).replace(" a ", " a".repeat(40))).find());
        org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(
                java.time.Duration.ofSeconds(5),
                () -> p.matcher("root:".repeat(200_000)).find());
        assertNotNull(RuleSupport.matched(p, "root:x:0:0:"));
    }

    @Test
    void productControlIsAtTheSiteRoot() {
        List<String> asked = new ArrayList<>();
        ExpressionCveRule rule =
                new ExpressionCveRule() {
                    @Override
                    protected void sendAndReceive(HttpMessage msg, boolean followRedirects) {
                        String path = msg.getRequestHeader().getURI().getEscapedPath();
                        asked.add(path);
                        // OFBiz serves its default page for each path below /webtools.
                        answer(msg, 200, "text/html", path.startsWith("/webtools/") ? "OFBiz" : "no");
                    }
                };
        rule.init(message("GET", "/", "text/html", "x"), parent);
        rule.scan();
        assertEquals(1, alerts.size());
    }

    @Test
    void highThresholdHidesLowConfidenceAlerts() {
        for (Plugin.AlertThreshold threshold :
                new Plugin.AlertThreshold[] {Plugin.AlertThreshold.MEDIUM, Plugin.AlertThreshold.HIGH}) {
            alerts.clear();
            ExpressionCveRule rule =
                    new ExpressionCveRule() {
                        @Override
                        protected void sendAndReceive(HttpMessage msg, boolean followRedirects) {
                            String path = msg.getRequestHeader().getURI().getEscapedPath();
                            answer(msg, 200, "text/html", path.startsWith("/geoserver") ? "GeoServer" : "no");
                        }
                    };
            rule.init(message("GET", "/", "text/html", "x"), parent);
            // The setters need a configuration.
            rule.setConfig(new org.zaproxy.zap.utils.ZapXmlConfiguration());
            rule.setAlertThreshold(threshold);
            rule.scan();
            assertEquals(threshold == Plugin.AlertThreshold.HIGH ? 0 : 1, alerts.size());
        }
    }

    @Test
    void lowStrengthAsksOnlyForCommonShellNames() {
        List<String> asked = new ArrayList<>();
        WebShellActiveRule rule =
                new WebShellActiveRule() {
                    @Override
                    protected void sendAndReceive(HttpMessage msg, boolean followRedirects) {
                        asked.add(msg.getRequestHeader().getURI().getEscapedPath());
                        answer(msg, 404, "text/html", "no");
                    }
                };
        rule.init(message("GET", "/", "text/html", "x"), parent);
        // The setters need a configuration.
        rule.setConfig(new org.zaproxy.zap.utils.ZapXmlConfiguration());
        rule.setAttackStrength(Plugin.AttackStrength.LOW);
        com.crimsonwall.crimsonrules.support.ProbeCache.clear();
        rule.scan();
        assertTrue(asked.contains("/wso.php"));
        assertFalse(asked.contains("/cmd.jsp"));
    }

    // The JWT control must go out without the scan user, or the endpoint looks public.
    @Test
    void jwtControlIsSentWithoutTheScanUser() throws Exception {
        String token = "eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.c2lnbmF0dXJl";
        HttpMessage base = message("GET", "/me", "text/html", "CW private");
        base.getRequestHeader().setHeader("Authorization", "Bearer " + token);
        HttpSender scanSender = mock(HttpSender.class);
        when(scanSender.getUser(any())).thenReturn(mock(User.class));
        when(parent.getHttpSender()).thenReturn(scanSender);
        for (AbstractCrimsonAppRule rule :
                new AbstractCrimsonAppRule[] {
                    new JwtSignatureAcceptanceScanRule(), new JwtNullSignatureScanRule()
                }) {
            rule.init(base, parent);
            try (MockedConstruction<HttpSender> senders = mockConstruction(HttpSender.class)) {
                rule.scan();
                ArgumentCaptor<HttpMessage> sent = ArgumentCaptor.forClass(HttpMessage.class);
                assertFalse(senders.constructed().isEmpty());
                verify(senders.constructed().get(0))
                        .sendAndReceive(sent.capture(), org.mockito.ArgumentMatchers.eq(false));
                assertFalse(
                        sent.getValue().getRequestHeader().getHeader("Authorization").contains(token));
            }
        }
    }
}
