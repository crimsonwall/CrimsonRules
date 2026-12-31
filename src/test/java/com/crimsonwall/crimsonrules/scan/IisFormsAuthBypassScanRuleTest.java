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
import static org.mockito.Answers.RETURNS_DEFAULTS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;

import com.crimsonwall.crimsonrules.support.Anonymous;
import com.crimsonwall.crimsonrules.support.IisFormsAuthSupport;
import com.crimsonwall.crimsonrules.support.RequestBudget;
import com.crimsonwall.crimsonrules.support.Seen;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.ResourceBundle;
import org.apache.commons.httpclient.HttpMethod;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.HostProcess;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpMethodHelper;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.zaproxy.zap.utils.I18N;

class IisFormsAuthBypassScanRuleTest {

    private static final String SECRET =
            "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
    private final List<Alert> alerts = new ArrayList<>();
    private HostProcess parent;

    @BeforeEach
    void setUp() {
        RequestBudget.clear();
        Seen.clear();
        alerts.clear();
        Constant.messages = new I18N(Locale.ENGLISH);
        Constant.messages.addMessageBundle(
                "crimsonrules",
                ResourceBundle.getBundle("com.crimsonwall.crimsonrules.resources.Messages"));
        parent =
                mock(
                        HostProcess.class,
                        invocation -> {
                            if ("alertFound".equals(invocation.getMethod().getName())) {
                                alerts.add(invocation.getArgument(0));
                            }
                            return RETURNS_DEFAULTS.answer(invocation);
                        });
    }

    private static HttpMessage response(int status, String body) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader("GET http://crimsonwall.com/ HTTP/1.1\r\nHost: crimsonwall.com\r\n\r\n");
        msg.setResponseHeader("HTTP/1.1 " + status + " X\r\nContent-Type: text/plain\r\n\r\n");
        msg.setResponseBody(body);
        return msg;
    }

    private static HttpMessage message(String method, String target, String type, String body) {
        try {
            HttpMessage msg =
                    new HttpMessage(
                            new HttpRequestHeader(
                                    method + " https://crimsonwall.com" + target + " HTTP/1.1"));
            msg.setResponseHeader(
                    new HttpResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: " + type + "\r\n"));
            msg.setResponseBody(body);
            return msg;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String configurationWithMachineKey() {
        return "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
                + "<configuration>\n"
                + "  <system.web>\n"
                + "    <machineKey validation=\"SHA1\" validationKey=\"" + SECRET
                + "\" decryptionKey=\"" + SECRET + "\" />\n"
                + "  </system.web>\n"
                + "</configuration>\n";
    }

    @Test
    void craftedTargetMatchesTheDocumentedPoC() {
        assertEquals("/web.config?rid=abc", IisFormsAuthSupport.controlTarget("abc"));
        assertEquals(
                "/(X(A))/web.config.js/ssssss/..?\\..\\\\\\?rid=abc",
                IisFormsAuthSupport.attackTarget("abc"));
        assertEquals("\\..\\\\\\?rid=abc", IisFormsAuthSupport.attackQuery("abc"));
    }

    @Test
    void nonceIsRandomHexOfFixedLength() {
        String first = IisFormsAuthSupport.newNonce();
        String second = IisFormsAuthSupport.newNonce();
        assertTrue(first.matches("[0-9a-f]{32}"));
        assertFalse(first.equals(second));
    }

    @Test
    @SuppressWarnings("deprecation")
    void exactRequestTargetIsPreservedForTheWire() throws Exception {
        HttpMessage msg =
                new HttpMessage(
                        new HttpRequestHeader(
                                "GET https://crimsonwall.com/ HTTP/1.1\r\n"
                                        + "Host: crimsonwall.com\r\n\r\n"));
        msg.getRequestHeader().setHeader("Cookie", "session=CW-1");
        msg.getRequestHeader().setHeader("Authorization", "Bearer token");
        msg.getRequestHeader().setHeader("Proxy-Authorization", "Basic abc");
        msg.getRequestHeader().setHeader("X-API-Key", "key");
        msg.getRequestHeader().setHeader("X-Auth-Token", "token");
        IisFormsAuthSupport.configureRequest(
                msg,
                IisFormsAuthSupport.attackPath(),
                IisFormsAuthSupport.attackQuery("abc"));
        assertTrue(msg.getRequestHeader().getPrimeHeader()
                .contains("/(X(A))/web.config.js/ssssss/..?\\..\\\\\\?rid=abc"));
        assertTrue(msg.getRequestHeader().getHeader("Cookie") == null);
        assertTrue(msg.getRequestHeader().getHeader("Authorization") == null);
        assertTrue(msg.getRequestHeader().getHeader("Proxy-Authorization") == null);
        assertTrue(msg.getRequestHeader().getHeader("X-API-Key") == null);
        assertTrue(msg.getRequestHeader().getHeader("X-Auth-Token") == null);

        HttpMethod method = new HttpMethodHelper().createRequestMethod(
                msg.getRequestHeader(), msg.getRequestBody());
        assertEquals(IisFormsAuthSupport.attackPath(), method.getPath());
        assertEquals(IisFormsAuthSupport.attackQuery("abc"), method.getQueryString());
    }

    @Test
    void recognizesStructuredWebConfigAndFlagsMachineKeyWithoutReadingIt() {
        String config = configurationWithMachineKey();
        IisFormsAuthSupport.ConfigMatch match =
                IisFormsAuthSupport.looksLikeWebConfig(config);
        assertTrue(match.matched());
        assertEquals(Alert.CONFIDENCE_HIGH, match.confidence());
        assertTrue(IisFormsAuthSupport.hasMachineKey(config));

        String redacted = IisFormsAuthSupport.redactConfiguration(config);
        assertTrue(redacted.contains("<machineKey redacted=\"true\"/>"));
        assertFalse(redacted.contains(SECRET));
        assertFalse(redacted.contains("SHA1"));
    }

    @Test
    void sanitizedAlertMessageDoesNotContainMachineKeyValue() throws Exception {
        HttpMessage attack = response(200, configurationWithMachineKey());
        HttpMessage sanitized = IisFormsAuthSupport.sanitizeForAlert(attack);
        String body = sanitized.getResponseBody().toString();
        assertFalse(body.contains(SECRET));
        assertTrue(body.contains("<machineKey redacted=\"true\"/>"));
        assertEquals(sanitized.getResponseBody().length(),
                sanitized.getResponseHeader().getContentLength());
    }

    @Test
    void redactionKeepsNamesAndDropsAllValues() {
        String redacted = IisFormsAuthSupport.redactConfiguration(
                "<configuration><!-- CW-comment --><connectionStrings>"
                        + "<add name=\"crimson-db\" connectionString=\"Password=CW-pass\" />"
                        + "</connectionStrings><appSettings>"
                        + "<add key=\"crimson-api\" value='CW-value'/></appSettings>"
                        + "<setting><value>CW-text</value></setting>"
                        + "<![CDATA[CW-cdata]]><add value=\"CW-cut");
        assertTrue(redacted.contains("name=\"crimson-db\""));
        assertTrue(redacted.contains("key=\"crimson-api\""));
        assertFalse(redacted.contains("CW-"));
    }

    @Test
    void sanitizedCopyKeepsTheExactRequestTarget() throws Exception {
        HttpMessage attack = response(200, configurationWithMachineKey());
        IisFormsAuthSupport.configureRequest(
                attack,
                IisFormsAuthSupport.attackPath(),
                IisFormsAuthSupport.attackQuery("CW-abc"));
        assertEquals(
                attack.getRequestHeader().getPrimeHeader(),
                IisFormsAuthSupport.sanitizeForAlert(attack).getRequestHeader().getPrimeHeader());
    }

    @Test
    void rejectsHtmlErrorPagesAndRandomXml() {
        assertFalse(IisFormsAuthSupport.looksLikeWebConfig(
                "<html><body>Login required. web.config <configuration>"
                        + "<system.web></system.web></configuration></body></html>").matched());
        assertFalse(IisFormsAuthSupport.looksLikeWebConfig(
                "<!DOCTYPE html><html><body>403 Forbidden</body></html>").matched());
        assertFalse(IisFormsAuthSupport.looksLikeWebConfig(
                "<?xml version=\"1.0\"?><root><item>web.config</item></root>").matched());
        assertFalse(IisFormsAuthSupport.looksLikeWebConfig(
                "<?xml version=\"1.0\"?><root><configuration><system.web>"
                        + "</system.web></configuration></root>").matched());
        assertFalse(IisFormsAuthSupport.looksLikeWebConfig("Forbidden").matched());
    }

    @Test
    void recognizesMalformedButStronglyMarkedConfigWithMediumConfidence() {
        IisFormsAuthSupport.ConfigMatch match = IisFormsAuthSupport.looksLikeWebConfig(
                "<configuration><system.web></system.web></configuration> trailing");
        assertTrue(match.matched());
        assertEquals(Alert.CONFIDENCE_MEDIUM, match.confidence());
    }

    @Test
    void reportsFindingOnlyForCraftedDisclosureWhereControlWasBlocked() throws Exception {
        String config = configurationWithMachineKey();
        IisFormsAuthSupport.Finding finding =
                IisFormsAuthSupport.evaluate(response(403, "Forbidden"), response(200, config));
        assertTrue(finding.vulnerable());
        assertEquals(Alert.CONFIDENCE_HIGH, finding.confidence());
        assertEquals(403, finding.controlStatus());
        assertEquals(200, finding.attackStatus());
        assertTrue(finding.machineKeyPresent());
    }

    @Test
    void staysSilentForPatchedTargetsLoginPagesAndAlreadyPublicControl() throws Exception {
        String config = configurationWithMachineKey();

        assertFalse(IisFormsAuthSupport.evaluate(
                response(403, "Forbidden"), response(404, "Not Found")).vulnerable());
        assertFalse(IisFormsAuthSupport.evaluate(
                response(403, "Forbidden"), response(403, "Forbidden")).vulnerable());
        assertFalse(IisFormsAuthSupport.evaluate(
                response(200, "<html><body>Login</body></html>"),
                response(200, "<html><body>Login</body></html>")).vulnerable());
        assertFalse(IisFormsAuthSupport.evaluate(
                response(200, config), response(200, config)).vulnerable());
        assertFalse(IisFormsAuthSupport.evaluate(
                response(403, "Forbidden"),
                response(200, "<html><body>No <configuration><system.web>"
                        + "</system.web></configuration></body></html>")).vulnerable());
    }

    @Test
    void ruleRaisesOneRedactedAlertForCraftedDisclosure() throws Exception {
        String config = configurationWithMachineKey();
        IisFormsAuthBypassScanRule rule =
                new IisFormsAuthBypassScanRule() {
                    @Override
                    protected HttpMessage sendProbe(
                            HttpMessage base, String rawPath, String rawQuery) {
                        try {
                            return rawPath.equals(IisFormsAuthSupport.controlPath())
                                    ? response(403, "Forbidden")
                                    : response(200, config);
                        } catch (Exception e) {
                            throw new IllegalStateException(e);
                        }
                    }
                };
        rule.init(message("GET", "/", "text/html", "x"), parent);
        rule.scan();
        assertEquals(1, alerts.size());
        Alert alert = alerts.get(0);
        assertEquals(Alert.RISK_HIGH, alert.getRisk());
        assertEquals(Alert.CONFIDENCE_HIGH, alert.getConfidence());
        assertEquals("60578/web.config", alert.getAlertRef());
        assertTrue(alert.getOtherInfo().contains("yes"));
        assertTrue(alert.getOtherInfo().contains("..?\\..\\\\\\?rid="));
        assertTrue(alert.getAttack().contains("/(X(A))/web.config.js/ssssss/..?\\..\\\\\\?rid="));
        assertFalse(alert.getMessage().getResponseBody().toString().contains(SECRET));
    }

    @Test
    void ruleStaysSilentForPatchedAndAlreadyPublicControl() throws Exception {
        IisFormsAuthBypassScanRule patched =
                new IisFormsAuthBypassScanRule() {
                    @Override
                    protected HttpMessage sendProbe(
                            HttpMessage base, String rawPath, String rawQuery) {
                        try {
                            return response(403, "Forbidden");
                        } catch (Exception e) {
                            throw new IllegalStateException(e);
                        }
                    }
                };
        patched.init(message("GET", "/", "text/html", "x"), parent);
        patched.scan();
        assertTrue(alerts.isEmpty());

        String config = configurationWithMachineKey();
        IisFormsAuthBypassScanRule alreadyPublic =
                new IisFormsAuthBypassScanRule() {
                    @Override
                    protected HttpMessage sendProbe(
                            HttpMessage base, String rawPath, String rawQuery) {
                        try {
                            return response(200, config);
                        } catch (Exception e) {
                            throw new IllegalStateException(e);
                        }
                    }
                };
        alreadyPublic.init(message("GET", "/", "text/html", "x"), parent);
        alreadyPublic.scan();
        assertTrue(alerts.isEmpty());
    }

    @Test
    void forcedUserModeSkipsTheRule() throws Exception {
        int[] sent = {0};
        IisFormsAuthBypassScanRule rule =
                new IisFormsAuthBypassScanRule() {
                    @Override
                    protected HttpMessage sendProbe(
                            HttpMessage base, String rawPath, String rawQuery) {
                        sent[0]++;
                        try {
                            return response(200, configurationWithMachineKey());
                        } catch (Exception e) {
                            throw new IllegalStateException(e);
                        }
                    }
                };
        rule.init(message("GET", "/", "text/html", "x"), parent);
        try (MockedStatic<Anonymous> anonymous = mockStatic(Anonymous.class)) {
            anonymous.when(Anonymous::isForcedUserMode).thenReturn(true);
            rule.scan();
        }
        assertEquals(0, sent[0]);
        assertTrue(alerts.isEmpty());
    }

    @Test
    void ruleMetadataAndExampleAlert() {
        IisFormsAuthBypassScanRule rule = new IisFormsAuthBypassScanRule();
        assertEquals(60578, rule.getId());
        assertTrue(rule.needsAnonymous());
        assertEquals(Alert.RISK_HIGH, rule.getRisk());
        assertEquals(41, rule.getCweId());
        List<Alert> examples = rule.getExampleAlerts();
        assertEquals(1, examples.size());
        assertEquals(Alert.CONFIDENCE_HIGH, examples.get(0).getConfidence());
    }
}
