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
package com.crimsonwall.crimsonrules;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonrules.config.CrimsonRulesConfig;
import com.crimsonwall.crimsonrules.support.Diagnostics;
import com.crimsonwall.crimsonrules.support.RequestBudget;
import com.crimsonwall.crimsonrules.support.RuleCatalog;
import com.crimsonwall.crimsonrules.support.RuleDefinitions;
import com.crimsonwall.crimsonrules.support.RuleDefinitions.Probe;
import com.crimsonwall.crimsonrules.support.RuleDefinitions.RuleDef;
import com.crimsonwall.crimsonrules.support.RuleSupport;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.regex.Pattern;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.core.scanner.AbstractPlugin;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.pscan.PluginPassiveScanner;

class CrimsonRulesValidationTest {

    private static Map<String, String> messages() throws Exception {
        Properties props = new Properties();
        try (InputStream in =
                CrimsonRulesValidationTest.class.getResourceAsStream(
                        "/com/crimsonwall/crimsonrules/resources/Messages.properties")) {
            assertNotNull(in, "Messages.properties must be on the classpath");
            props.load(in);
        }
        Map<String, String> out = new HashMap<>();
        for (String key : props.stringPropertyNames()) {
            out.put(key, props.getProperty(key));
            assertFalse(out.get(key).isBlank(), "blank message for " + key);
        }
        return out;
    }

    @Test
    void dataDefinitionsAreValidAndComplete() throws Exception {
        assertEquals(RuleDefinitions.SCHEMA_VERSION, RuleDefinitions.schemaVersion());
        assertTrue(RuleDefinitions.size() >= 34, "expected data-driven rule defs");
        assertNotNull(RuleDefinitions.get("vite"));
        Set<String> keys = new HashSet<>();
        for (Map.Entry<String, RuleDef> e : RuleDefinitions.all().entrySet()) {
            RuleDef def = e.getValue();
            assertNotNull(def.key());
            assertFalse(def.key().isBlank(), "blank key for " + e.getKey());
            assertTrue(keys.add(def.key()), "duplicate data rule key " + def.key());
            assertFalse(def.probes().isEmpty(), "no probes for " + def.key());
            assertTrue(def.cwe() > 0, "cwe for " + def.key());
            assertTrue(def.wasc() > 0, "wasc for " + def.key());
            for (Probe p : def.probes()) {
                assertNotNull(p.path(), "null path in " + def.key());
                assertTrue(p.method() != null && !p.method().isBlank(), "method in " + def.key());
                assertTrue(
                        p.risk() >= 0 && p.risk() <= 3, "risk range in " + def.key() + "/" + p.ref());
                assertTrue(
                        p.confidence() >= 0 && p.confidence() <= 3,
                        "confidence range in " + def.key() + "/" + p.ref());
                assertTrue(p.minStrength() >= 0 && p.minStrength() <= 3, "strength in " + def.key());
                assertNotNull(p.statuses());
            }
        }
    }

    @Test
    void everyCatalogRuleHasMessagesAndLoadableClass() throws Exception {
        Map<String, String> props = messages();
        Set<String> classNames = new HashSet<>();
        Set<String> messageKeys = new HashSet<>();
        for (RuleCatalog.RuleInfo info : RuleCatalog.RULES) {
            assertTrue(classNames.add(info.className()), "duplicate class " + info.className());
            assertTrue(
                    messageKeys.add(info.family() + ":" + info.messageKey()),
                    "duplicate messageKey " + info.messageKey());
            for (String suffix : List.of("name", "desc", "soln", "refs")) {
                String key = "crimsonrules." + info.messageKey() + "." + suffix;
                assertTrue(props.containsKey(key), "missing message key " + key);
            }
            Class<?> type = Class.forName(info.className());
            if ("passive".equals(info.family())) {
                assertTrue(
                        PluginPassiveScanner.class.isAssignableFrom(type),
                        info.className() + " must extend PluginPassiveScanner");
            } else {
                assertTrue(
                        AbstractPlugin.class.isAssignableFrom(type),
                        info.className() + " must extend AbstractPlugin");
            }
        }
    }


    @Test
    void probesJsonRegexesCompileAndMatcherFixturesWork() throws Exception {
        String json;
        try (InputStream in =
                CrimsonRulesValidationTest.class.getResourceAsStream(
                        "/com/crimsonwall/crimsonrules/resources/probes.json")) {
            assertNotNull(in);
            json = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        JSONObject root = new JSONObject(json);
        assertEquals(RuleDefinitions.SCHEMA_VERSION, root.getInt("schemaVersion"));
        for (String id : root.keySet()) {
            if (!id.matches("\\d+")) continue;
            JSONArray probes = root.getJSONObject(id).getJSONArray("probes");
            for (int i = 0; i < probes.length(); i++) {
                JSONObject p = probes.getJSONObject(i);
                for (String field : List.of("bodyRegex", "bodyNotRegex", "headerRegex", "headerNotRegex", "evidenceRegex")) {
                    String raw = p.optString(field, "");
                    if (!raw.isEmpty()) {
                        Pattern.compile(raw, Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
                    }
                }
            }
        }
        // Fixture 1: positive Vite client response.
        RuleDefinitions.Probe vite = RuleDefinitions.get("vite").probes().get(0);
        assertTrue(RuleSupport.matchesProbe(vite, fixture(200, "text/javascript", "@vite/client")));
        assertFalse(RuleSupport.matchesProbe(vite, fixture(404, "text/html", "missing")));
        assertFalse(RuleSupport.matchesProbe(vite, fixture(200, "text/html", "patched")));
        // Fixture 2: header regex (Starlette/Uvicorn banner).
        RuleDefinitions.Probe starlette = RuleDefinitions.get("starlette").probes().get(0);
        assertTrue(RuleSupport.matchesProbe(starlette, fixture(200, "text/html", "hello", "Server: uvicorn")));
        assertFalse(RuleSupport.matchesProbe(starlette, fixture(200, "text/html", "hello", "Server: nginx")));
        // Fixture 3: negative body regex rejects login page for TeamCity.
        RuleDefinitions.Probe teamcity = RuleDefinitions.get("teamcity").probes().get(0);
        assertTrue(RuleSupport.matchesProbe(teamcity, fixture(200, "application/xml", "<buildNumber>1</buildNumber><internalId>x</internalId><server>y</server>")));
        assertFalse(RuleSupport.matchesProbe(teamcity, fixture(200, "application/xml", "<buildNumber>1</buildNumber><internalId>x</internalId><server>y</server> Authentication required")));
        // Fixture 4: Apollo/GraphQL introspection response requires JSON content type.
        RuleDefinitions.Probe graphql = RuleDefinitions.get("graphql").probes().get(0);
        assertTrue(RuleSupport.matchesProbe(graphql, fixture(200, "application/json", "{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"}}}}")));
        assertFalse(RuleSupport.matchesProbe(graphql, fixture(200, "text/html", "{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"}}}}")));
        // Fixture 5: Spring Actuator env requires JSON and propertySources.
        RuleDefinitions.Probe actuator = RuleDefinitions.get("actuator").probes().stream()
                .filter(p -> p.ref().equals("env"))
                .findFirst().orElseThrow();
        assertTrue(RuleSupport.matchesProbe(actuator, fixture(200, "application/json", "{\"propertySources\":[]}")));
        assertFalse(RuleSupport.matchesProbe(actuator, fixture(200, "text/html", "{\"propertySources\":[]}")));
        // Fixture 6: Apache traversal requires passwd marker.
        RuleDefinitions.Probe apache = RuleDefinitions.get("apachetraversal").probes().get(0);
        assertTrue(RuleSupport.matchesProbe(apache, fixture(200, "text/plain", "root:x:0:0:root:/root:/bin/bash")));
        assertFalse(RuleSupport.matchesProbe(apache, fixture(403, "text/plain", "root:x:0:0:root:/root:/bin/bash")));
        // Fixture 7: Prometheus requires text/plain and HELP/TYPE markers.
        RuleDefinitions.Probe prometheus = RuleDefinitions.get("prometheus").probes().get(0);
        assertTrue(RuleSupport.matchesProbe(prometheus, fixture(200, "text/plain", "# HELP up 1\n# TYPE up gauge\n")));
        assertFalse(RuleSupport.matchesProbe(prometheus, fixture(200, "text/plain", "# HELP up 1\n")));
    }

    @Test
    void everyDataRuleHasMatchingPositiveAndNegativeFixture() {
        Map<String, String[]> fixtures = new java.util.LinkedHashMap<>();
        // key -> {status, contentType, body, extraHeader}
        fixtures.put("vite", new String[] {"200", "text/javascript", "@vite/client", ""});
        fixtures.put("starlette", new String[] {"200", "text/html", "ok", "Server: uvicorn"});
        fixtures.put("axis", new String[] {"200", "text/xml", "And now... Some Services", ""});
        fixtures.put("teamcity", new String[] {"200", "application/xml",
                "<buildNumber>1</buildNumber><internalId>x</internalId><server>y</server>", ""});
        fixtures.put("apachetraversal", new String[] {"200", "text/plain",
                "root:x:0:0:root:/root:/bin/bash", ""});
        fixtures.put("f5", new String[] {"200", "text/plain", "BIG-IP release 16", ""});
        fixtures.put("ciscoasa", new String[] {"200", "text/plain",
                "INTERNAL_PASSWORD_ENABLED=1 CONF_VIRTUAL_KEYBOARD=1", ""});
        fixtures.put("weblogic", new String[] {"200", "text/html",
                "WebLogic Server Administration Console", ""});
        fixtures.put("joomla", new String[] {"200", "application/json",
                "{\"links\":{},\"attributes\":{}}", ""});
        fixtures.put("ivanti", new String[] {"200", "application/json",
                "{\"build\":\"1\",\"system-information\":{},\"software-inventory\":{}}", ""});
        fixtures.put("screenconnect", new String[] {"200", "text/html",
                "SetupWizardPage ContentPanel SetupWizard", ""});
        fixtures.put("checkpoint", new String[] {"200", "text/plain",
                "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false", ""});
        fixtures.put("panos", new String[] {"200", "text/html",
                "Zero Touch Provisioning mainui.javascript", "Set-Cookie: PHPSESSID=abc"});
        fixtures.put("fortinet", new String[] {"200", "application/json",
                "{\"http_method\":\"GET\",\"ENC\":\"x\"}", ""});
        fixtures.put("confluencesetup", new String[] {"200", "text/plain",
                "The zip file did not contain an entry exportDescriptor.properties", ""});
        fixtures.put("actuator", new String[] {"200", "application/json", "{\"_links\":{}}", ""});
        fixtures.put("h2console", new String[] {"200", "text/html",
                "H2 Console login.jsp?jsessionid=abc", ""});
        fixtures.put("elasticsearch", new String[] {"200", "application/json",
                "{\"cluster_name\":\"x\",\"version\":{\"number\":\"8\"}}", ""});
        fixtures.put("dockerapi", new String[] {"200", "text/plain", "OK\n", "Api-Version: 1.43"});
        fixtures.put("kubernetes", new String[] {"200", "application/json",
                "{\"kind\":\"NamespaceList\",\"items\":[]}", ""});
        fixtures.put("graphql", new String[] {"200", "application/json",
                "{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"}}}}", ""});
        fixtures.put("zabbix", new String[] {"302", "text/html", "",
                "Location: zabbix.php?action=dashboard.view"});
        fixtures.put("openfire", new String[] {"200", "text/plain",
                "openfire.log org.jivesoftware.", ""});
        fixtures.put("coldfusion", new String[] {"200", "text/plain",
                "root:x:0:0:root:/root:/bin/bash", ""});
        fixtures.put("goanywhere", new String[] {"200", "text/html",
                "Create an administrator account GoAnywhere", ""});
        fixtures.put("forgerock", new String[] {"200", "text/html",
                "Version Information", "Set-Cookie: JSESSIONID=abc"});
        fixtures.put("arcadyan", new String[] {"200", "text/html",
                "URLToken(cgi_path) pppoe wan", ""});
        fixtures.put("jolokia", new String[] {"200", "application/json",
                "{\"agent\":\"1\",\"protocol\":\"7\"}", ""});
        fixtures.put("apidocs", new String[] {"200", "text/html", "swagger-ui", ""});
        fixtures.put("jenkins", new String[] {"200", "text/html",
                "Script Console Groovy", ""});
        fixtures.put("prometheus", new String[] {"200", "text/plain",
                "# HELP up 1\n# TYPE up gauge\n", ""});
        fixtures.put("solr", new String[] {"200", "application/json",
                "{\"lucene\":{},\"solr-spec-version\":\"9\"}", ""});
        fixtures.put("nginxsurface", new String[] {"200", "text/html", "ok", "Server: nginx"});
        fixtures.put("internalservices", new String[] {"200", "application/json", "",
                "Docker-Distribution-Api-Version: registry/2.0"});
        for (RuleDef def : RuleDefinitions.all().values()) {
            String[] f = fixtures.get(def.key());
            assertNotNull(f, "missing positive fixture for data rule " + def.key());
            HttpMessage positive =
                    fixture(
                            Integer.parseInt(f[0]),
                            f[1],
                            f[2],
                            f[3].isEmpty() ? null : f[3]);
            boolean matched =
                    def.probes().stream().anyMatch(p -> RuleSupport.matchesProbe(p, positive));
            assertTrue(matched, "no probe matched fixture for " + def.key());
            // Patched/benign 200 response replaces the vulnerable marker and headers.
            HttpMessage negative = fixture(200, "text/html", "ok patched", "Server: apache");
            assertFalse(
                    def.probes().stream().anyMatch(p -> RuleSupport.matchesProbe(p, negative)),
                    "probe unexpectedly matched patched fixture for " + def.key());
        }
    }

    @Test
    void requestBudgetCapsPerHostAndTracksDiagnostics() {
        int previous = CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.get();
        try {
            CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.set(2);
            RequestBudget.clear();
            Diagnostics.reset();
            assertTrue(RequestBudget.tryAcquire("example.com"));
            assertTrue(RequestBudget.tryAcquire("EXAMPLE.COM"));
            assertFalse(RequestBudget.tryAcquire("example.com"));
            assertEquals(2, RequestBudget.used("example.com"));
            assertTrue(RequestBudget.tryAcquire("other.example.org"));
            assertTrue(Diagnostics.snapshot().get("budgetSkipped") >= 1);
            assertTrue(Diagnostics.snapshot().containsKey("probeRequests"));
            assertTrue(Diagnostics.snapshot().containsKey("probeFailures"));
            assertTrue(Diagnostics.snapshot().containsKey("cacheHits"));
            Diagnostics.recordFailure("probe failed detail");
            assertTrue(Diagnostics.recentFailures().contains("probe failed detail"));
            CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.set(0);
            assertTrue(RequestBudget.tryAcquire("example.com"));
            assertTrue(RequestBudget.tryAcquire("example.com"));
        } finally {
            CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.set(previous);
            RequestBudget.clear();
            Diagnostics.reset();
        }
    }

    private static HttpMessage fixture(int status, String contentType, String body) {
        return fixture(status, contentType, body, null);
    }

    private static HttpMessage fixture(int status, String contentType, String body, String extraHeader) {
        try {
            String response =
                    "HTTP/1.1 " + status + " OK\r\nContent-Type: " + contentType + "\r\n"
                            + (extraHeader == null ? "" : extraHeader + "\r\n") + "\r\n";
            return new HttpMessage(
                    "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
                    new byte[0],
                    response,
                    body.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    @Test
    void sourceMessageKeysExistInProperties() throws Exception {
        Map<String, String> props = messages();
        Map<String, String> messageKeyByClass = new HashMap<>();
        for (RuleCatalog.RuleInfo info : RuleCatalog.RULES) {
            messageKeyByClass.put(info.className(), info.messageKey());
        }
        Pattern literal = Pattern.compile("\"(crimsonrules\\.[A-Za-z0-9_.-]+)\"");
        Pattern concatenated =
                Pattern.compile("messageKey\\(\\)\\s*\\+\\s*\"([A-Za-z0-9_.-]+)\"");
        List<String> missing = new ArrayList<>();
        try (Stream<Path> files = Files.walk(Path.of("src/main/java"))) {
            for (Path file : files.filter(p -> p.toString().endsWith(".java")).toList()) {
                String source = Files.readString(file, StandardCharsets.UTF_8);
                Matcher lm = literal.matcher(source);
                while (lm.find()) {
                    String key = lm.group(1);
                    if (key.endsWith(".") || key.equals("crimsonrules.options")) {
                        continue;
                    }
                    if (!props.containsKey(key)) {
                        missing.add(file.getFileName() + ": " + key);
                    }
                }
                String className =
                        file.toString()
                                .replace("src/main/java/", "")
                                .replace('/', '.')
                                .replace(".java", "");
                String ruleKey = messageKeyByClass.get(className);
                if (ruleKey != null) {
                    Matcher cm = concatenated.matcher(source);
                    while (cm.find()) {
                        String key = "crimsonrules." + ruleKey + "." + cm.group(1);
                        if (!props.containsKey(key)) {
                            missing.add(file.getFileName() + ": " + key);
                        }
                    }
                }
            }
        }
        assertTrue(missing.isEmpty(), "Missing Messages.properties keys: " + missing);
    }

    @Test
    void catalogRegistrationMatchesBuildManifest() throws Exception {
        String build = Files.readString(Path.of("build.gradle.kts"));
        String ascan = section(build, "ascanrules {");
        String pscan = section(build, "pscanrules {");
        for (RuleCatalog.RuleInfo info : RuleCatalog.RULES) {
            String registered = "register(\"" + info.className() + "\")";
            if ("passive".equals(info.family())) {
                assertTrue(pscan.contains(registered), "missing passive registration " + info.id());
            } else {
                assertTrue(ascan.contains(registered), "missing active registration " + info.id());
            }
        }
    }

    private static String section(String build, String marker) {
        int start = build.indexOf(marker);
        assertTrue(start >= 0, "missing " + marker);
        int depth = 0;
        for (int i = start + marker.length() - 1; i < build.length(); i++) {
            char c = build.charAt(i);
            if (c == '{') depth++;
            if (c == '}') {
                depth--;
                if (depth == 0) {
                    return build.substring(start, i + 1);
                }
            }
        }
        return build.substring(start);
    }

    @Test
    void thirdPartyAllowlistMatchesExactAndSubdomainOnly() {
        String previous = CrimsonRulesConfig.THIRD_PARTY_BUCKET_ALLOWLIST.get();
        try {
            CrimsonRulesConfig.THIRD_PARTY_BUCKET_ALLOWLIST.set("example-bucket.s3.amazonaws.com, buckets.test");
            assertTrue(CrimsonRulesConfig.thirdPartyHostAllowed("example-bucket.s3.amazonaws.com"));
            assertTrue(CrimsonRulesConfig.thirdPartyHostAllowed("EXAMPLE-BUCKET.S3.AMAZONAWS.COM"));
            assertTrue(CrimsonRulesConfig.thirdPartyHostAllowed("eu.buckets.test"));
            assertFalse(CrimsonRulesConfig.thirdPartyHostAllowed("evil-example-bucket.s3.amazonaws.com"));
            assertFalse(CrimsonRulesConfig.thirdPartyHostAllowed("buckets.test.evil.invalid"));
            assertFalse(CrimsonRulesConfig.thirdPartyHostAllowed(null));
            CrimsonRulesConfig.THIRD_PARTY_BUCKET_ALLOWLIST.set("");
            assertFalse(CrimsonRulesConfig.thirdPartyHostAllowed("example-bucket.s3.amazonaws.com"));
        } finally {
            CrimsonRulesConfig.THIRD_PARTY_BUCKET_ALLOWLIST.set(previous);
        }
    }
}
