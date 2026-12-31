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

import com.crimsonwall.crimsonrules.support.Diagnostics;
import com.crimsonwall.crimsonrules.support.RequestBudget;
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Seen;
import com.crimsonwall.crimsonrules.support.Thresholds;
import com.crimsonwall.crimsonrules.support.TlsHello;
import com.crimsonwall.crimsonrules.support.TlsProbe;
import java.io.IOException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpMessage;

/** 60576 - HTTPS server without post-quantum key exchange. */
public class PostQuantumTlsRule extends AbstractKeyedHostRule {

    private static final Logger LOGGER = LogManager.getLogger(PostQuantumTlsRule.class);

    public PostQuantumTlsRule() {
        super(
                60576,
                "pqctls",
                Alert.RISK_LOW,
                Alert.CONFIDENCE_MEDIUM,
                327,
                4,
                Category.SERVER,
                "OWASP_2025_A04");
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null || !base.getRequestHeader().isSecure()) {
            return;
        }
        String host;
        int port;
        try {
            host = base.getRequestHeader().getURI().getHost();
            port = base.getRequestHeader().getURI().getPort();
        } catch (IOException e) {
            LOGGER.debug("No host name in the base request: {}", e.getMessage());
            return;
        }
        if (host == null || host.isEmpty()) {
            return;
        }
        // The URI class keeps the brackets of an IPv6 address.
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        if (port <= 0) {
            port = 443;
        }
        // Check each host and port one time in each scan.
        String target = host.toLowerCase(java.util.Locale.ROOT) + ":" + port;
        if (!Seen.first("pqc|" + System.identityHashCode(getParent()) + "|" + target)) {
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
        TlsHello.Reply answer = probe(route, host, port, TlsHello.postQuantum(host));
        if (answer == null || !answer.refusesPostQuantum()) {
            return;
        }
        // The control shows that the server talks TLS to this scanner.
        TlsHello.Reply control = probe(route, host, port, TlsHello.control(host));
        if (control == null || !control.isHello()) {
            return;
        }
        Thresholds.raise(
                newAlert()
                        .setRisk(Alert.RISK_LOW)
                        .setConfidence(Alert.CONFIDENCE_MEDIUM)
                        .setName(getName())
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setEvidence(answer.text())
                        .setAttack("TLS 1.3 ClientHello with post-quantum groups only")
                        .setOtherInfo(
                                RuleSupport.msg(
                                        messageKey() + "otherinfo",
                                        target,
                                        answer.text(),
                                        control.text()))
                        .setMessage(base),
                getAlertThreshold());
    }

    // Sends one hello. Gives null when the rule must stop or the answer did not arrive.
    // ZAP marks the delay getter for removal. ZAP gives no other way to read the value.
    @SuppressWarnings("removal")
    private TlsHello.Reply probe(TlsProbe.Route route, String host, int port, byte[] hello) {
        if (isStop() || !RequestBudget.tryAcquire(getParent(), host)) {
            return null;
        }
        try {
            // The probe does not use the ZAP sender. So the rule applies the scan delay here.
            int delay = getDelayInMs();
            if (delay > 0) {
                Thread.sleep(delay);
            }
            Diagnostics.requestSent();
            return TlsProbe.exchange(route, host, port, hello);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } catch (IOException | RuntimeException e) {
            Diagnostics.requestFailed();
            Diagnostics.recordFailure(host + " TLS probe: " + e.getMessage());
            LOGGER.debug("TLS probe failed for {}:{}: {}", host, port, e.getMessage());
            return null;
        }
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
