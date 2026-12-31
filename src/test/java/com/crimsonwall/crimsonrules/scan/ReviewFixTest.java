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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonrules.config.CrimsonRulesConfig;
import com.crimsonwall.crimsonrules.support.JetLeakSupport;
import com.crimsonwall.crimsonrules.support.JwtSupport;
import com.crimsonwall.crimsonrules.support.ProbeCache;
import com.crimsonwall.crimsonrules.support.RequestBudget;
import com.crimsonwall.crimsonrules.support.RuleDefinitions;
import com.crimsonwall.crimsonrules.support.RuleDefinitions.Probe;
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Seen;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.Random;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;

/** Regression tests for the review findings. No test opens a network connection. */
class ReviewFixTest {

    private static HttpMessage message(String method, String path, String type, String body)
            throws Exception {
        HttpMessage msg =
                new HttpMessage(
                        new HttpRequestHeader(
                                method + " https://crimsonwall.com" + path + " HTTP/1.1"));
        msg.setResponseHeader(
                new HttpResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: " + type + "\r\n"));
        msg.getResponseBody().setBody(body);
        return msg;
    }

    @Test
    void dataProbesRunInLinearTimeOnLargePages() throws Exception {
        HttpMessage page = message("GET", "/", "application/json", "<p>a</p>".repeat(125_000));
        assertTimeoutPreemptively(
                Duration.ofSeconds(20),
                () -> {
                    for (RuleDefinitions.RuleDef def : RuleDefinitions.all().values()) {
                        for (Probe probe : def.probes()) {
                            RuleSupport.matchesProbe(probe, page);
                        }
                    }
                });
    }

    @Test
    void jwtSearchRunsInLinearTimeOnHostileText() {
        String hostile = "eyJ".repeat(300_000);
        assertTimeoutPreemptively(Duration.ofSeconds(10), () -> JwtSupport.findTokens(hostile));
        assertEquals(1, JwtSupport.findTokens("t=eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.c2ln;").size());
    }

    @Test
    void tamperedSignatureAlwaysChangesTheBytes() {
        Random random = new Random(1);
        for (int i = 0; i < 500; i++) {
            byte[] signature = new byte[32];
            random.nextBytes(signature);
            String text = Base64.getUrlEncoder().withoutPadding().encodeToString(signature);
            String tampered = JwtSupport.tamperSignature("aaaa.bbbb." + text);
            assertFalse(
                    Arrays.equals(
                            signature, Base64.getUrlDecoder().decode(tampered.split("\\.")[2])));
        }
    }

    @Test
    void pageThatPrintsEveryPathIsRejected() throws Exception {
        AbstractCrimsonHostRule rule =
                new ViteDevServerScanRule() {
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
                            boolean followRedirects,
                            boolean useCache) {
                        try {
                            return message("GET", path, "text/html", "No page " + path);
                        } catch (Exception e) {
                            return null;
                        }
                    }
                };
        Pattern marker = Pattern.compile("@vite/client");
        HttpMessage hit = message("GET", "/@vite/client", "text/html", "No page /@vite/client");
        assertTrue(
                rule.matchesRandomPath(
                        hit, m -> marker.matcher(m.getResponseBody().toString()).find()));
    }

    @Test
    void viteFileRouteNeedsMoreThanAContentTypeText() throws Exception {
        Probe probe =
                RuleDefinitions.get("vite").probes().stream()
                        .filter(p -> p.ref().equals("vite-fs"))
                        .findFirst()
                        .orElseThrow();
        assertFalse(
                RuleSupport.matchesProbe(
                        probe,
                        message(
                                "GET",
                                "/@fs/",
                                "text/html",
                                "<meta http-equiv=\"Content-Type\">")));
    }

    @Test
    void probeCacheSeparatesRequestsWithDifferentHeaders() throws Exception {
        HttpMessage plain = message("GET", "/@vite/client", "text/html", "echo");
        HttpMessage upgrade = message("GET", "/@vite/client", "text/html", "echo");
        upgrade.getRequestHeader().setHeader("Upgrade", "websocket");
        upgrade.getRequestHeader().setHeader("Connection", "Upgrade");
        assertFalse(ProbeCache.key(plain).equals(ProbeCache.key(upgrade)));
        ProbeCache.clear();
    }

    @Test
    void jetLeakFindsSignatureAfterLongHeaders() throws Exception {
        HttpMessage msg = message("GET", "/positive/60508", "text/plain", "");
        for (int i = 0; i < 12; i++) {
            msg.getResponseHeader().setHeader("X-Crimson-Padding-" + i, "padding-value");
        }
        msg.getResponseHeader()
                .setHeader("X-Crimson-Error", "400 Illegal character 0x0 in state CW <<< CW-jet");
        assertTrue(JetLeakSupport.isVulnerableResponse(msg));
        assertTrue(JetLeakSupport.evidence(msg).contains("<<<"));
    }

    @Test
    void eachScanHasItsOwnBudget() {
        int before = CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.get();
        CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.set(1);
        try {
            Object first = new Object();
            assertTrue(RequestBudget.tryAcquire(first, "crimsonwall.com"));
            assertFalse(RequestBudget.tryAcquire(first, "crimsonwall.com"));
            assertTrue(RequestBudget.tryAcquire(new Object(), "crimsonwall.com"));
        } finally {
            CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.set(before);
            RequestBudget.clear();
        }
    }

    @Test
    void behinderCountSurvivesRuleCopies() throws Exception {
        Seen.clear();
        StringBuilder body = new StringBuilder();
        Random random = new Random(2);
        for (int i = 0; i < 200; i++) {
            body.append((char) ('!' + random.nextInt(90)));
        }
        HttpMessage msg = message("POST", "/crimson.php", "text/plain", "QkJCQg==");
        msg.getRequestBody().setBody(body.toString());
        new WebShellTrafficPassiveRule().scanHttpResponseReceive(msg, 1, null);
        new WebShellTrafficPassiveRule().scanHttpResponseReceive(msg, 2, null);
        // The third copy raises an alert. Without a ZAP task helper the raise call fails.
        assertThrows(
                RuntimeException.class,
                () -> new WebShellTrafficPassiveRule().scanHttpResponseReceive(msg, 3, null));
    }

    @Test
    void hashTextIsNotGodzillaTraffic() {
        assertFalse(WebShellTrafficPassiveRule.isGodzilla("a1".repeat(32)));
    }

    @Test
    void reflectedPayloadIsNotAMetadataMarker() throws Exception {
        String url = "http://metadata.google.internal/computeMetadata/v1/";
        String body =
                CloudMetadataSsrfRule.withoutPayload(
                        message("GET", "/x", "text/html", "You asked for " + url), url);
        assertEquals(
                0,
                CloudMetadataSsrfRule.newMarkers(
                        Pattern.compile("(?i)(project-id|computeMetadata)"), body, ""));
        assertEquals(
                0,
                CloudMetadataSsrfRule.newMarkers(
                        Pattern.compile("(?m)^hostname"), "hostname", "hostname"));
    }

    @Test
    void onlyAKeycloakIssuerIsKeycloak() {
        assertFalse(KeycloakSecurityScanRule.isKeycloakIssuer("https://crimsonwall.com/oidc"));
        assertTrue(KeycloakSecurityScanRule.isKeycloakIssuer("https://crimsonwall.com/realms/a"));
    }

    @Test
    void azureHostRootHasNoContainer() {
        assertEquals("/", BucketExposureRule.firstSegment("/"));
        assertEquals("/", BucketExposureRule.firstSegment(""));
    }

    @Test
    void encodedEchoIsNotExecution() {
        assertFalse(
                WebShellCanaryRule.isExecuted("?cmd=echo+CWtoken", "CWtoken", "echo CWtoken"));
        assertTrue(WebShellCanaryRule.isExecuted("CWtoken", "CWtoken", "echo CWtoken"));
    }
}
