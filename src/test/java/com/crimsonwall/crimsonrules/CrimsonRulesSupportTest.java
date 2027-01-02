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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonrules.support.BlindCodeInjectionSupport;
import com.crimsonwall.crimsonrules.support.BlindCodeInjectionSupport.OobPayload;
import com.crimsonwall.crimsonrules.support.BlindCodeInjectionSupport.Payload;
import com.crimsonwall.crimsonrules.support.EsiSupport;
import com.crimsonwall.crimsonrules.support.HostHeaderSupport;
import com.crimsonwall.crimsonrules.support.IdorSupport;
import com.crimsonwall.crimsonrules.support.HostHeaderSupport.ProbePlan;
import com.crimsonwall.crimsonrules.support.JwtSupport;
import com.crimsonwall.crimsonrules.support.ProbeCache;
import com.crimsonwall.crimsonrules.support.Redaction;
import com.crimsonwall.crimsonrules.support.RuleDefinitions;
import com.crimsonwall.crimsonrules.support.HostHeaderSupport.Variant;
import com.crimsonwall.crimsonrules.support.JetLeakSupport;
import com.crimsonwall.crimsonrules.support.NoSqlSupport;
import com.crimsonwall.crimsonrules.support.NoSqlSupport.JsonLeaf;
import com.crimsonwall.crimsonrules.support.NoSqlSupport.JsonMutation;
import com.crimsonwall.crimsonrules.support.NoSqlSupport.Operator;
import com.crimsonwall.crimsonrules.support.NoSqlSupport.PairMutation;
import com.crimsonwall.crimsonrules.support.OAuthSupport;
import com.crimsonwall.crimsonrules.support.OAuthSupport.Discovery;
import com.crimsonwall.crimsonrules.support.Php2ShellSupport;
import com.crimsonwall.crimsonrules.support.RailsSupport;
import com.crimsonwall.crimsonrules.support.RuleCatalog;
import com.crimsonwall.crimsonrules.support.StrutsSupport;
import com.crimsonwall.crimsonrules.support.StrutsSupport.ProductProbe;
import com.crimsonwall.crimsonrules.support.TransformationSupport;
import com.crimsonwall.crimsonrules.support.TransformationSupport.Check;
import com.crimsonwall.crimsonrules.support.TransformationSupport.Probe;
import com.crimsonwall.crimsonrules.support.XmlSupport;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;

class CrimsonRulesSupportTest {

    private static HttpMessage message(String request, String responseBody) {
        try {
            return new HttpMessage(
                    request,
                    new byte[0],
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n",
                    responseBody.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static HttpMessage messageWithResponseHeader(String value) {
        try {
            return new HttpMessage(
                    "GET http://example.com/ HTTP/1.1\r\n\r\n",
                    new byte[0],
                    "HTTP/1.1 200 OK\r\nX-CrimsonRules: " + value + "\r\n\r\n",
                    new byte[0]);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    @Test
    void hostHeaderReflectionDetectedAndRefererEchoRejected() {
        HttpMessage base =
                message(
                        "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
                        "Welcome to https://example.com/");
        assertEquals("example.com", HostHeaderSupport.originalHost(base));
        ProbePlan plan =
                HostHeaderSupport.plan(base, Variant.HOST, "canary.example.com", "refcanary");
        assertEquals("canary.example.com", plan.headers().get("Host"));
        assertTrue(plan.headers().get("Referer").contains("refcanary"));

        HttpMessage attack =
                message(
                        "GET http://example.com/ HTTP/1.1\r\nHost: canary.example.com\r\n\r\n",
                        "Reset link: https://canary.example.com/reset");
        assertTrue(HostHeaderSupport.isHostReflection(base, attack, plan));
        assertTrue(HostHeaderSupport.isStatusEquivalent(base, attack));

        HttpMessage echoed =
                message(
                        "GET http://example.com/ HTTP/1.1\r\nHost: canary.example.com\r\n\r\n",
                        "Host: canary.example.com Referer: https://canary.example.com/refcanary");
        assertFalse(HostHeaderSupport.isHostReflection(base, echoed, plan));
        assertEquals(
                List.of(Variant.HOST, Variant.X_FORWARDED_HOST),
                HostHeaderSupport.variantsForStrength(1));
        assertEquals(4, HostHeaderSupport.variantsForStrength(3).size());
    }

    @Test
    void esiDetectorRequiresProcessedMarkers() {
        EsiSupport.Probe probe = EsiSupport.createProbe();
        assertTrue(probe.payload().contains("<!--esi-->"));
        assertTrue(probe.expected().contains("<!--esx-->"));
        assertFalse(EsiSupport.isProcessed("", probe.payload(), probe));
        assertTrue(EsiSupport.isProcessed("", "x " + probe.expected() + " y", probe));
        assertFalse(EsiSupport.isProcessed(probe.expected(), probe.expected(), probe));
    }

    @Test
    void transformationStrengthGatingAndDetection() {
        assertEquals(7, TransformationSupport.checksForStrength(0).size());
        assertEquals(11, TransformationSupport.checksForStrength(1).size());
        assertEquals(14, TransformationSupport.checksForStrength(2).size());
        assertEquals(14, TransformationSupport.checksForStrength(3).size());
        for (int strength = 0; strength <= 3; strength++) {
            for (Check check : TransformationSupport.checksForStrength(strength)) {
                Probe probe = check.builder().apply("");
                assertNotNull(probe);
                assertFalse(probe.expected().isEmpty(), check.id());
                String expected = probe.expected().get(0);
                assertTrue(
                        TransformationSupport.isTransformation(
                                "benign response",
                                "prefix " + expected + " suffix",
                                probe.payload(),
                                probe),
                        check.id());
                assertFalse(
                        TransformationSupport.isTransformation(
                                "prefix " + expected,
                                "prefix " + expected,
                                probe.payload(),
                                probe),
                        check.id());
            }
        }
        Probe arithmetic =
                TransformationSupport.checksForStrength(0).stream()
                        .filter(c -> c.id().equals("arithmetic"))
                        .findFirst()
                        .orElseThrow()
                        .builder()
                        .apply("");
        assertFalse(
                TransformationSupport.isTransformation(
                        "benign",
                        "prefix " + arithmetic.expected().get(0),
                        arithmetic.expected().get(0).getBytes(StandardCharsets.UTF_8),
                        arithmetic));
    }

    @Test
    void transformationProbesCoverActiveScanPlusPlusPlusExtras() {
        List<String> ids =
                TransformationSupport.checksForStrength(3).stream().map(Check::id).toList();
        assertTrue(ids.contains("quote-consumption"));
        assertTrue(ids.contains("legacy-url-decode"));
        assertTrue(ids.contains("surrogate-replacement"));
        assertTrue(ids.contains("unicode-bitwise-overflow"));
        assertTrue(ids.contains("unicode-space-conversion"));
    }

    @Test
    void blindCodePayloadsAreLanguageAwareAndTimingAware() {
        List<Payload> php = BlindCodeInjectionSupport.payloadsFor("/index.php");
        assertTrue(php.stream().allMatch(p -> p.language().equals("php")));
        assertTrue(php.get(0).render(5).contains("sleep 5"));
        assertTrue(BlindCodeInjectionSupport.payloadsFor("/app.rb").stream()
                .allMatch(p -> p.language().equals("ruby")));
        assertTrue(BlindCodeInjectionSupport.payloadsFor("/app.pl").stream()
                .allMatch(p -> p.language().equals("perl")));
        assertTrue(BlindCodeInjectionSupport.payloadsFor("/app.jsp").stream()
                .allMatch(p -> p.language().equals("java")));
        assertTrue(BlindCodeInjectionSupport.payloadsFor("/index").size() >= 9);
        assertTrue(BlindCodeInjectionSupport.looksDelayed(5100, 100, 5));
        assertFalse(BlindCodeInjectionSupport.looksDelayed(2500, 100, 5));
        assertFalse(BlindCodeInjectionSupport.looksDelayed(5100, 4500, 5));
    }

    @Test
    void blindCodeOobPayloadsAreLanguageAwareAndRenderHost() throws Exception {
        List<OobPayload> php = BlindCodeInjectionSupport.oobPayloadsFor("/index.php");
        assertTrue(php.stream().allMatch(p -> p.language().equals("php")));
        List<OobPayload> perl = BlindCodeInjectionSupport.oobPayloadsFor("/app.pl");
        assertTrue(perl.stream().allMatch(p -> p.language().equals("perl")));
        List<OobPayload> ruby = BlindCodeInjectionSupport.oobPayloadsFor("/app.rb");
        assertTrue(ruby.stream().allMatch(p -> p.language().equals("ruby")));
        assertFalse(BlindCodeInjectionSupport.oobPayloadsFor(null).isEmpty());
        assertFalse(BlindCodeInjectionSupport.oobPayloadsFor("/unknown").isEmpty());

        String host = "CW-test-oast.crimsonwall.com";
        for (OobPayload payload : BlindCodeInjectionSupport.oobPayloadsFor(null)) {
            String rendered = payload.render(host);
            // A search for plain addresses must not find the host or its domain.
            assertFalse(rendered.contains(host));
            assertFalse(rendered.contains("crimsonwall.com"));
            assertFalse(rendered.contains("{H}"));
            // A shell must still make the complete address.
            assertEquals("-s http://" + host + "/", runWithEcho(shellText(payload, rendered)));
        }
    }

    // Gets the part of a payload that the interpreter gives to the shell.
    private static String shellText(OobPayload payload, String rendered) {
        if (payload.language().equals("php")) {
            int start = rendered.indexOf("system('") + "system('".length();
            return rendered.substring(start, rendered.indexOf("')", start));
        }
        return rendered.substring(rendered.indexOf('|') + 1);
    }

    // Runs the text in sh. The command echo replaces curl, so there is no network traffic.
    private static String runWithEcho(String command) throws Exception {
        assertTrue(command.startsWith("curl "));
        Process process =
                new ProcessBuilder("sh", "-c", "echo " + command.substring("curl ".length()))
                        .redirectErrorStream(true)
                        .start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, process.waitFor(), output);
        return output.strip();
    }

    @Test
    void strutsPayloadsAndDetection() {
        ProductProbe probe = StrutsSupport.contentTypesProbe();
        assertEquals(probe.x() * probe.y(), Integer.parseInt(probe.product()));
        String[] payloads = StrutsSupport.contentTypePayloads(probe);
        assertEquals(2, payloads.length);
        assertTrue(payloads[0].contains(probe.x() + "*" + probe.y()));
        assertTrue(payloads[0].contains("multipart/form-data"));
        assertTrue(payloads[1].startsWith("%{"));
        String path = StrutsSupport.namespacePath("/foo/bar.action", 12, 34);
        assertEquals("/foo/$%7B(12*34)%7D/bar.action", path);
        assertTrue(StrutsSupport.isActionLikePath("/foo/bar.action"));
        assertFalse(StrutsSupport.isActionLikePath("/static/app.js"));
        HttpMessage base = message("GET http://example.com/ HTTP/1.1\r\n\r\n", "ok");
        HttpMessage attack = messageWithResponseHeader(probe.product());
        assertTrue(StrutsSupport.containsProduct(base, attack, probe.product()));
        HttpMessage leakyBase = messageWithResponseHeader(probe.product());
        assertFalse(StrutsSupport.containsProduct(leakyBase, attack, probe.product()));
    }

    @Test
    void railsDisclosureRequiresBaselineWithoutHostsIndicator() {
        assertTrue(RailsSupport.isDisclosed("", "127.0.0.1 localhost"));
        assertFalse(RailsSupport.isDisclosed("127.0.0.1", "127.0.0.1 localhost"));
        assertTrue(RailsSupport.isVerified("normal page"));
        assertFalse(RailsSupport.isVerified("127.0.0.1 leaked"));
        assertTrue(RailsSupport.DISCLOSURE_ACCEPT.contains("e*c/h*s*s{{"));
    }

    @Test
    void jetLeakSignature() {
        assertTrue(
                JetLeakSupport.isVulnerableResponse(
                        "HTTP/1.1 400 Illegal character 0x0 in state ... <<< ..."));
        assertFalse(JetLeakSupport.isVulnerableResponse("HTTP/1.1 200 OK"));
    }

    @Test
    void xmlFingerprintAndHandlingDetection() {
        HttpMessage json =
                message("POST http://example.com/ HTTP/1.1\r\n\r\n", "<html><body>ok");
        HttpMessage xml =
                message(
                        "POST http://example.com/ HTTP/1.1\r\n\r\n",
                        "<result><item>ok</item></result>");
        String baseFp = XmlSupport.fingerprint(json);
        String xmlFp = XmlSupport.fingerprint(xml);
        assertFalse(baseFp.equals(xmlFp));
        assertTrue(XmlSupport.isXmlHandled(baseFp, xmlFp, baseFp));
        assertFalse(XmlSupport.isXmlHandled(baseFp, xmlFp, xmlFp));
        assertFalse(XmlSupport.isXmlHandled(baseFp, baseFp, baseFp));
        assertTrue(XmlSupport.isAlreadyXml("application/xml; charset=utf-8"));
    }

    @Test
    void nosqlJsonMutationPreservesShapeAndInjectsOperators() {
        Object root = NoSqlSupport.parseJson("{\"username\":\"admin\",\"nested\":{\"password\":\"secret\"}}");
        assertNotNull(root);
        List<JsonLeaf> leaves = NoSqlSupport.collectLeaves(root, 10);
        assertEquals(2, leaves.size());
        JsonLeaf nested = leaves.stream().filter(l -> l.path().contains("nested")).findFirst().orElseThrow();
        JsonMutation mutation = NoSqlSupport.mutateJson(root, nested, Operator.NE, nested.value());
        JSONObject control = new JSONObject(mutation.controlJson());
        JSONObject attack = new JSONObject(mutation.attackJson());
        assertEquals("admin", control.getString("username"));
        assertEquals("secret", control.getJSONObject("nested").getString("password"));
        assertTrue(attack.getJSONObject("nested").getJSONObject("password").has("$ne"));
        assertTrue(attack.getJSONObject("nested").getJSONObject("password").isNull("$ne"));
        assertTrue(mutation.payload().contains("$ne"));

        JsonMutation timing = NoSqlSupport.mutateJsonTiming(root, nested, 5, nested.value());
        assertTrue(timing.attackJson().contains("$where"));
        assertTrue(timing.attackJson().contains("sleep(5000)||true"));
        assertEquals(1, NoSqlSupport.operatorsForStrength(0).size());
        assertEquals(2, NoSqlSupport.operatorsForStrength(1).size());
        assertEquals(3, NoSqlSupport.operatorsForStrength(2).size());
    }

    @Test
    void nosqlBracketMutationAndErrorDifferential() {
        String raw = "username=admin&password=secret";
        assertEquals(2, NoSqlSupport.countParams(raw));
        assertEquals("password", NoSqlSupport.paramName(raw, 1));
        PairMutation mutation = NoSqlSupport.bracketMutation(raw, 1, Operator.NE);
        assertNotNull(mutation);
        assertTrue(mutation.controlParams().contains("password%5Bzzz%5D="));
        assertTrue(mutation.attackParams().contains("password%5B%24ne%5D=1"));
        assertTrue(mutation.attackParams().startsWith("username=admin&"));

        assertNotNull(
                NoSqlSupport.detectError(
                        "", "MongoServerError: unknown top level operator: $where"));
        assertNull(
                NoSqlSupport.detectError(
                        "MongoServerError: unknown top level operator: $where",
                        "MongoServerError: unknown top level operator: $where"));

        assertTrue(
                NoSqlSupport.isDifferential(
                        200, "Invalid credentials", 302, "Redirecting to dashboard", "{\"$ne\":null}"));
        assertFalse(
                NoSqlSupport.isDifferential(
                        200, "Invalid credentials", 400, "Bad request", "{\"$ne\":null}"));
        assertFalse(
                NoSqlSupport.isDifferential(
                        200, "Welcome admin", 200, "Invalid input", "{\"$ne\":null}"));
        assertFalse(
                NoSqlSupport.isDifferential(
                        200,
                        "Invalid credentials",
                        200,
                        "Echo: {\"$ne\":null}",
                        "{\"$ne\":null}"));
        assertFalse(
                NoSqlSupport.isDifferential(
                        200, "same response", 200, "same response", "{\"$ne\":null}"));
    }

    @Test
    void php2ShellSessionProbeSignature() {
        String response =
                "Warning: Session ID is too long or contains illegal characters\n"
                        + "Warning: Failed to read session data\n"
                        + "Warning: Failed to write session data (files)";
        assertTrue(Php2ShellSupport.hasSessionProbeSignature(response));
        assertFalse(Php2ShellSupport.hasSessionProbeSignature("all good"));
        String body = Php2ShellSupport.multipartBody("boundary");
        assertTrue(body.contains(Php2ShellSupport.UPLOAD_PROGRESS_FIELD));
        assertTrue(body.contains("--boundary--"));
    }

    @Test
    void oauthDiscoveryParsing() {
        String json =
                "{\"issuer\":\"https://id.example.com\","
                        + "\"authorization_endpoint\":\"https://id.example.com/authorize\","
                        + "\"token_endpoint\":\"https://id.example.com/token\","
                        + "\"registration_endpoint\":\"https://id.example.com/register\","
                        + "\"response_types_supported\":[\"code\",\"token\"],"
                        + "\"grant_types_supported\":[\"authorization_code\",\"password\"]}";
        assertTrue(OAuthSupport.looksLikeOAuthMetadata("application/json", json));
        Discovery discovery = OAuthSupport.parse(json);
        assertNotNull(discovery);
        assertEquals("https://id.example.com", discovery.issuer());
        assertTrue(discovery.dynamicRegistration());
        assertTrue(discovery.implicitFlow());
        assertTrue(discovery.passwordGrant());
        assertTrue(discovery.endpoints().contains("token_endpoint=https://id.example.com/token"));
        assertNull(OAuthSupport.parse("not json"));
        assertFalse(OAuthSupport.looksLikeOAuthMetadata("application/json", "{}"));
    }

    @Test
    void redactionHidesCommonSecrets() {
        String redacted =
                Redaction.redact(
                        "Authorization: Bearer abcdefghijklmnop password=supersecret AIzaSyA1234567890abcdefghijklmnopqrstuvwxyz");
        assertFalse(redacted.contains("abcdefghijklmnop"));
        assertFalse(redacted.contains("supersecret"));
        assertFalse(redacted.contains("AIzaSyA1234567890"));

        String jsonRedacted = Redaction.redact("{\"password\":\"supersecret\",\"client_secret\":\"abcdef\"}");
        assertFalse(jsonRedacted.contains("supersecret"));
        assertFalse(jsonRedacted.contains("abcdef"));
        String xmlRedacted =
                Redaction.redact(
                        "<config><password>xmlsecret</password><ds:SignatureValue>sigsecret</ds:SignatureValue></config>");
        assertFalse(xmlRedacted.contains("xmlsecret"));
        assertFalse(xmlRedacted.contains("sigsecret"));
        String samlRedacted =
                Redaction.redact(
                        "<saml:Assertion ID=\"a\"><saml:Subject>user@example.com</saml:Subject></saml:Assertion>");
        assertTrue(samlRedacted.contains("[redacted-saml-assertion]"));
        assertFalse(samlRedacted.contains("user@example.com"));

        assertNotNull(RuleDefinitions.get("vite"));
        assertNotNull(RuleDefinitions.get("actuator"));
        assertNotNull(RuleDefinitions.byId(60519));
        assertEquals(org.parosproxy.paros.core.scanner.Alert.RISK_HIGH,
                RuleDefinitions.get("apachetraversal").probes().get(0).risk());
        assertEquals(org.parosproxy.paros.core.scanner.Alert.CONFIDENCE_HIGH,
                RuleDefinitions.get("apachetraversal").probes().get(0).confidence());
    }

    @Test
    void idorSupportClassifiesAndTampersIdentifiers() {
        assertTrue(IdorSupport.isUuid("123e4567-e89b-12d3-a456-426614174000"));
        assertFalse(IdorSupport.isUuid("not-a-uuid"));
        String tamperedUuid = IdorSupport.tamperUuid("123e4567-e89b-12d3-a456-426614174000");
        assertNotNull(tamperedUuid);
        assertFalse(tamperedUuid.equals("123e4567-e89b-12d3-a456-426614174000"));
        assertTrue(IdorSupport.isOpaqueId("abc123"));
        assertTrue(IdorSupport.isOpaqueId("AbC+123/xyz="));
        assertFalse(IdorSupport.isOpaqueId("123456"));
        assertFalse(IdorSupport.isOpaqueId("abcdef"));
        assertFalse(IdorSupport.isOpaqueId("file.name123"));
        assertFalse(IdorSupport.isOpaqueId("short"));
        String tampered = IdorSupport.tamperOpaque("AbC+123/xyz=");
        assertNotNull(tampered);
        assertFalse(tampered.equals("AbC+123/xyz="));
        assertEquals("abc120", IdorSupport.tamperOpaque("abc123"));
    }

    @Test
    void probeCacheKeyIncludesMethodUrlAndContextSlot() {
        HttpMessage get = message("GET http://example.com/path HTTP/1.1\r\nHost: example.com\r\n\r\n", "ok");
        HttpMessage head = message("HEAD http://example.com/path HTTP/1.1\r\nHost: example.com\r\n\r\n", "");
        assertTrue(ProbeCache.key(get).startsWith("GET http://example.com/path|ctx="));
        assertTrue(ProbeCache.key(head).startsWith("HEAD http://example.com/path|ctx="));
        assertFalse(ProbeCache.key(get).equals(ProbeCache.key(head)));
        ProbeCache.clear();
    }

    @Test
    void jwtSupportMutatesAndDetectsAlgNone() {
        String header =
                java.util.Base64.getUrlEncoder()
                        .withoutPadding()
                        .encodeToString("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes());
        String payload =
                java.util.Base64.getUrlEncoder()
                        .withoutPadding()
                        .encodeToString("{\"sub\":\"123\"}".getBytes());
        String token = header + "." + payload + ".c2ln";
        assertFalse(JwtSupport.isAlgNone(token));
        String unsigned = JwtSupport.withAlg(token, "none", false);
        assertNotNull(unsigned);
        assertTrue(JwtSupport.isAlgNone(unsigned));
        assertTrue(JwtSupport.isEmptySignature(unsigned));
        assertTrue(JwtSupport.redact(token).contains("..."));
        assertFalse(JwtSupport.redact(token).equals(token));

        String tampered = JwtSupport.tamperSignature(token);
        assertNotNull(tampered);
        assertFalse(tampered.equals(token));
        assertTrue(JwtSupport.header(tampered).similar(JwtSupport.header(token)));
        assertNull(JwtSupport.tamperSignature("eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."));
        assertTrue(JwtSupport.looksLikeAuthError("HTTP 401 Unauthorized - invalid token"));
        assertFalse(JwtSupport.looksLikeAuthError("{\"account\":\"123\"}"));
        assertTrue(JwtSupport.similarBody("{\"id\":1,\"name\":\"a\"}", "{\"id\":1,\"name\":\"b\"}"));
        assertFalse(JwtSupport.similarBody("", "different response body"));
    }

    @Test
    void catalogHasUniqueStablePluginIds() {
        assertEquals(84, RuleCatalog.RULES.size());
        Set<Integer> ids = new HashSet<>();
        for (RuleCatalog.RuleInfo info : RuleCatalog.RULES) {
            assertTrue(
                    (info.id() >= 60500 && info.id() < 60600)
                            || (info.id() >= 60600 && info.id() < 60640),
                    "unexpected id " + info.id());
            assertTrue(ids.add(info.id()), "duplicate id " + info.id());
            assertNotNull(info.className());
        }
    }
}
