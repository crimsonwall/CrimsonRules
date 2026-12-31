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

import com.crimsonwall.crimsonrules.config.CrimsonRulesConfig;
import com.crimsonwall.crimsonrules.support.Diagnostics;
import com.crimsonwall.crimsonrules.support.PhpFpmSmuggleSupport;
import com.crimsonwall.crimsonrules.support.RawHttpProbe;
import com.crimsonwall.crimsonrules.support.RequestBudget;
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Seen;
import com.crimsonwall.crimsonrules.support.Thresholds;
import com.crimsonwall.crimsonrules.support.TlsProbe;
import java.io.IOException;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.apache.commons.httpclient.URI;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpMessage;

/**
 * 60577 - PHP-FPM FastCGI request smuggling through an unread request body (CVE-2026-129289).
 *
 * <p>The rule sends a malformed multipart POST with a harmless FastCGI request at byte 5120 of the
 * body, followed by a GET on the same HTTP connection. On a vulnerable PHP-FPM behind a front end
 * that reuses FastCGI connections and for an application that opens php://input without reading it,
 * PHP-FPM accepts the leftover bytes as a new request. The forged request only names a random path
 * that does not exist, so it gets PHP-FPM's 404 "File not found." answer and executes no PHP code.
 * A well-formed multipart control with the same bytes must leave the follow-up answer unchanged.
 */
public class PhpFpmSmuggleRule extends AbstractKeyedHostRule {

    private static final Logger LOGGER = LogManager.getLogger(PhpFpmSmuggleRule.class);

    /** How many poisoned request pairs one scan may send. The keep-alive reuse race needs retries. */
    static final int MAX_ATTEMPTS = 6;

    /** How many connections the probe opens when a connection breaks in the middle. */
    private static final int MAX_SESSIONS = 3;

    public PhpFpmSmuggleRule() {
        super(
                60577,
                "phpfpmsmuggle",
                Alert.RISK_HIGH,
                Alert.CONFIDENCE_HIGH,
                444,
                26,
                Category.INJECTION,
                "CVE-2026-129289");
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setAlertRef("60577/fastcgi-reuse")
                        .setName(getName())
                        .setRisk(getRisk())
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setEvidence("HTTP 404: File not found.")
                        .setOtherInfo(
                                RuleSupport.msg(
                                        messageKey() + "otherinfo", "/", "example.com:80"))
                        .build());
    }

    @Override
    public void scan() {
        if (!CrimsonRulesConfig.ALLOW_UPLOAD_PROBES.get()) {
            return;
        }
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        String host;
        boolean tls;
        int port;
        String path;
        try {
            URI uri = base.getRequestHeader().getURI();
            host = uri.getHost();
            tls = "https".equalsIgnoreCase(uri.getScheme());
            port = uri.getPort() > 0 ? uri.getPort() : (tls ? 443 : 80);
            path = requestTarget(uri);
        } catch (IOException | RuntimeException e) {
            LOGGER.debug("No usable URL in the base request: {}", e.getMessage());
            return;
        }
        if (host == null || host.isBlank() || path == null) {
            return;
        }
        // The URI class keeps the brackets of an IPv6 address.
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        String target = host.toLowerCase(Locale.ROOT) + ":" + port;
        // Check each host and port one time in each scan.
        if (!Seen.first("fpm|" + System.identityHashCode(getParent()) + "|" + target)) {
            return;
        }
        TlsProbe.Route route = route(host);
        if (route == null) {
            LOGGER.warn(
                    "Crimson Rules rule {} skips {}. It cannot use the ZAP connection settings."
                            + " A SOCKS proxy is one cause.",
                    getId(),
                    target);
            return;
        }
        String hostHeader = hostHeader(base, host, port, tls);
        RawHttpProbe.Response forged =
                probe(host, route, host, port, tls, path, hostHeader);
        if (forged == null) {
            return;
        }
        if (!controlClean(host, route, host, port, tls, path, hostHeader)) {
            return;
        }
        Thresholds.raise(
                newAlert()
                        .setAlertRef("60577/fastcgi-reuse")
                        .setName(getName())
                        .setRisk(getRisk())
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setAttack(
                                "POST "
                                        + path
                                        + " with a malformed multipart body and a FastCGI request at offset 5120,"
                                        + " then GET "
                                        + path
                                        + " on the same HTTP connection")
                        .setEvidence("HTTP 404: " + PhpFpmSmuggleSupport.FILE_NOT_FOUND)
                        .setOtherInfo(
                                RuleSupport.msg(
                                        messageKey() + "otherinfo", path, target))
                        .setMessage(base),
                getAlertThreshold());
    }

    // Tries the poisoned pair up to MAX_ATTEMPTS times. Gives the forged answer when the follow-up
    // request receives it.
    private RawHttpProbe.Response probe(
            String budgetHost,
            TlsProbe.Route route,
            String host,
            int port,
            boolean tls,
            String path,
            String hostHeader) {
        int attempts = 0;
        int sessions = 0;
        while (attempts < MAX_ATTEMPTS && sessions < MAX_SESSIONS && !isStop()) {
            sessions++;
            RawHttpProbe.Session session = null;
            try {
                if (!take(budgetHost, 1)) {
                    return null;
                }
                session = RawHttpProbe.open(route, host, port, tls);
                session.write(
                        PhpFpmSmuggleSupport.httpRequest(
                                "GET", path, hostHeader, null, null));
                RawHttpProbe.Response baseline = session.readResponse();
                if (!PhpFpmSmuggleSupport.isUsableBaseline(baseline)) {
                    return null;
                }
                while (attempts < MAX_ATTEMPTS && !isStop()) {
                    String boundary = PhpFpmSmuggleSupport.randomBoundary();
                    String script = PhpFpmSmuggleSupport.randomScriptPath();
                    byte[] body = PhpFpmSmuggleSupport.poisonedBody(boundary, script);
                    byte[] post =
                            PhpFpmSmuggleSupport.httpRequest(
                                    "POST",
                                    path,
                                    hostHeader,
                                    Map.of(
                                            "Content-Type",
                                            "multipart/form-data; boundary=" + boundary),
                                    body);
                    byte[] get =
                            PhpFpmSmuggleSupport.httpRequest(
                                    "GET", path, hostHeader, null, null);
                    if (!take(budgetHost, 2)) {
                        return null;
                    }
                    attempts++;
                    session.write(PhpFpmSmuggleSupport.concat(post, get));
                    RawHttpProbe.Response first = session.readResponse();
                    RawHttpProbe.Response second =
                            first == null ? null : session.readResponse();
                    if (first == null || second == null) {
                        // The connection broke. Open a new one for the remaining attempts.
                        break;
                    }
                    if (PhpFpmSmuggleSupport.isForgedResponse(second)) {
                        return second;
                    }
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            } catch (IOException | RuntimeException e) {
                Diagnostics.requestFailed();
                Diagnostics.recordFailure(budgetHost + " PHP-FPM probe: " + e.getMessage());
                LOGGER.debug(
                        "PHP-FPM probe failed for {}:{}: {}", host, port, e.getMessage());
            } finally {
                if (session != null) {
                    session.close();
                }
            }
        }
        return null;
    }

    // The same two steps with a well-formed multipart body. PHP reads the whole body, so the
    // follow-up answer must stay the baseline answer.
    private boolean controlClean(
            String budgetHost,
            TlsProbe.Route route,
            String host,
            int port,
            boolean tls,
            String path,
            String hostHeader) {
        RawHttpProbe.Session session = null;
        try {
            if (!take(budgetHost, 1)) {
                return false;
            }
            session = RawHttpProbe.open(route, host, port, tls);
            session.write(
                    PhpFpmSmuggleSupport.httpRequest("GET", path, hostHeader, null, null));
            RawHttpProbe.Response baseline = session.readResponse();
            if (!PhpFpmSmuggleSupport.isUsableBaseline(baseline)) {
                return false;
            }
            String boundary = PhpFpmSmuggleSupport.randomBoundary();
            String script = PhpFpmSmuggleSupport.randomScriptPath();
            byte[] body = PhpFpmSmuggleSupport.controlBody(boundary, script);
            byte[] post =
                    PhpFpmSmuggleSupport.httpRequest(
                            "POST",
                            path,
                            hostHeader,
                            Map.of("Content-Type", "multipart/form-data; boundary=" + boundary),
                            body);
            byte[] get =
                    PhpFpmSmuggleSupport.httpRequest("GET", path, hostHeader, null, null);
            if (!take(budgetHost, 2)) {
                return false;
            }
            session.write(PhpFpmSmuggleSupport.concat(post, get));
            RawHttpProbe.Response first = session.readResponse();
            RawHttpProbe.Response second = first == null ? null : session.readResponse();
            return first != null
                    && second != null
                    && !PhpFpmSmuggleSupport.isForgedResponse(second)
                    && second.status() == baseline.status();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } catch (IOException | RuntimeException e) {
            Diagnostics.requestFailed();
            Diagnostics.recordFailure(budgetHost + " PHP-FPM control: " + e.getMessage());
            LOGGER.debug("PHP-FPM control failed for {}:{}: {}", host, port, e.getMessage());
            return false;
        } finally {
            if (session != null) {
                session.close();
            }
        }
    }

    // Takes the budget, waits for the scan delay and records the requests that are about to go out.
    // ZAP marks the delay getter for removal. ZAP gives no other way to read the value.
    @SuppressWarnings("removal")
    private boolean take(String host, int count) throws InterruptedException {
        if (isStop()) {
            return false;
        }
        for (int i = 0; i < count; i++) {
            if (!RequestBudget.tryAcquire(getParent(), host)) {
                LOGGER.debug("Per-host request budget reached for {}; skipping probe", host);
                return false;
            }
        }
        // The probe does not use the ZAP sender. So the rule applies the scan delay here.
        int delay = getDelayInMs();
        if (delay > 0) {
            Thread.sleep(delay);
        }
        for (int i = 0; i < count; i++) {
            Diagnostics.requestSent();
        }
        return true;
    }

    private static String requestTarget(URI uri) throws IOException {
        String path = uri.getEscapedPath();
        if (path == null || path.isEmpty()) {
            path = "/";
        }
        String query = uri.getEscapedQuery();
        String target = query == null || query.isEmpty() ? path : path + "?" + query;
        return target.length() <= 2048 ? target : null;
    }

    private static String hostHeader(HttpMessage base, String host, int port, boolean tls) {
        String raw = base.getRequestHeader().getHeader("Host");
        if (raw != null && !raw.isBlank() && noControl(raw.trim())) {
            return raw.trim();
        }
        String authority = host.indexOf(':') >= 0 ? "[" + host + "]" : host;
        if ((tls && port == 443) || (!tls && port == 80)) {
            return authority;
        }
        return authority + ":" + port;
    }

    private static boolean noControl(String value) {
        if (value.isEmpty()) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c <= 0x20 || c == 0x7F) {
                return false;
            }
        }
        return true;
    }

    // Gives the route from the ZAP options. A test can replace this method.
    // ZAP marks the core getter as old. The network add-on still sets the value.
    @SuppressWarnings({"deprecation", "removal"})
    protected TlsProbe.Route route(String host) {
        try {
            return TlsProbe.route(
                    Model.getSingleton().getOptionsParam().getConnectionParam(), host);
        } catch (RuntimeException e) {
            LOGGER.debug("No ZAP connection settings: {}", e.getMessage());
            return null;
        }
    }
}
