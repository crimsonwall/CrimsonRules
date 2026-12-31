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
import com.crimsonwall.crimsonrules.support.Seen;
import com.crimsonwall.crimsonrules.support.HostHeaderSupport;
import com.crimsonwall.crimsonrules.support.HostHeaderSupport.ProbePlan;
import com.crimsonwall.crimsonrules.support.Support;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.commons.httpclient.URI;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.AbstractAppPlugin;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Detects host header poisoning (password reset poisoning / cache poisoning) and, at INSANE
 * strength, arbitrary Host header acceptance useful for DNS rebinding.
 */
public class HostHeaderInjectionScanRule extends AbstractAppPlugin {

    private static final Logger LOGGER = LogManager.getLogger(HostHeaderInjectionScanRule.class);
    private static final String PREFIX = "crimsonrules.hostheader.";
    private static final int PLUGIN_ID = 60501;

    @Override
    public int getId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return Constant.messages.getString(PREFIX + "name");
    }

    @Override
    public String getDescription() {
        return Constant.messages.getString(PREFIX + "desc");
    }

    @Override
    public String getSolution() {
        return Constant.messages.getString(PREFIX + "soln");
    }

    @Override
    public String getReference() {
        return Constant.messages.getString(PREFIX + "refs");
    }

    @Override
    public int getCategory() {
        return Category.INJECTION;
    }

    @Override
    public int getRisk() {
        return Alert.RISK_MEDIUM;
    }

    @Override
    public int getCweId() {
        return 20;
    }

    @Override
    public int getWascId() {
        return 20;
    }

    @Override
    public Map<String, String> getAlertTags() {
        return Map.of("OWASP_2025_A05", "", "WSTG-V42-CONF-07", "");
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setConfidence(Alert.CONFIDENCE_MEDIUM)
                        .setAttack("abc123.example.com")
                        .setEvidence("https://abc123.example.com/reset?token=...")
                        .build());
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null || base.getResponseHeader().isEmpty()) {
            return;
        }
        String originalHost = HostHeaderSupport.originalHost(base);
        if (originalHost.isEmpty()) {
            return;
        }
        // Gate on the current host being reflected somewhere in the baseline response.
        if (!Support.fullResponse(base).contains(originalHost)) {
            return;
        }
        List<HostHeaderSupport.Variant> variants =
                HostHeaderSupport.variantsForStrength(Support.level(getAttackStrength()));
        for (HostHeaderSupport.Variant variant : variants) {
            if (isStop()) {
                return;
            }
            testVariant(base, originalHost, variant);
        }
    }

    private void testVariant(
            HttpMessage base, String originalHost, HostHeaderSupport.Variant variant) {
        String canaryHost = HostHeaderSupport.canaryHost(originalHost);
        String refererCanary = Support.randomString(8);
        ProbePlan plan = HostHeaderSupport.plan(base, variant, canaryHost, refererCanary);
        HttpMessage attack = getNewMsg();
        appendCacheBuster(attack);

        for (Map.Entry<String, String> header : plan.headers().entrySet()) {
            attack.getRequestHeader().setHeader(header.getKey(), header.getValue());
        }
        if (variant == HostHeaderSupport.Variant.HOST) {
            // ZAP's network layer normalises the Host header from the URI unless the "host"
            // user-object property is set. This keeps the connection on the original target
            // while sending the canary Host value.
            Map<String, Object> props = new java.util.HashMap<>();
            props.put("host", plan.canaryHost());
            attack.setUserObject(props);
        }
        try {
            sendAndReceive(attack);
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(
                    "Host header probe failed for {}: {}",
                    attack.getRequestHeader().getURI(),
                    e.getMessage());
            return;
        }

        if (HostHeaderSupport.isHostReflection(base, attack, plan)) {
            String dedupeKey = originalHost + "|" + variant.alertSuffix();
            if (Seen.first("HostHeaderInjectionScanRule|" + System.identityHashCode(getParent()) + "|" + dedupeKey)) {
                String evidence =
                        Support.snippetAround(
                                Support.fullResponse(attack), plan.canaryHost(), 80);
                Thresholds.raise(
                        newAlert()
                                .setAlertRef(PLUGIN_ID + "/" + variant.alertSuffix())
                                .setName(Constant.messages.getString(PREFIX + "name"))
                                .setConfidence(Alert.CONFIDENCE_MEDIUM)
                                .setAttack(plan.canaryHost())
                                .setEvidence(evidence)
                                .setOtherInfo(
                                        Constant.messages.getString(
                                                PREFIX + "otherinfo", variant.header()))
                                .setMessage(attack),
                        getAlertThreshold());
            }
            return;
        }

        if (variant == HostHeaderSupport.Variant.HOST
                && Support.level(getAttackStrength()) >= 3
                && HostHeaderSupport.isStatusEquivalent(base, attack)) {
            String dedupeKey = originalHost + "|arbitrary";
            if (Seen.first("HostHeaderInjectionScanRule|" + System.identityHashCode(getParent()) + "|" + dedupeKey)) {
                Thresholds.raise(
                        newAlert()
                                .setAlertRef(PLUGIN_ID + "/arbitrary")
                                .setName(Constant.messages.getString(PREFIX + "arbitrary.name"))
                                .setRisk(Alert.RISK_LOW)
                                .setConfidence(Alert.CONFIDENCE_LOW)
                                .setAttack(plan.canaryHost())
                                .setEvidence(
                                        Constant.messages.getString(
                                                PREFIX + "arbitrary.evidence",
                                                Support.status(attack),
                                                plan.canaryHost()))
                                .setOtherInfo(Constant.messages.getString(PREFIX + "arbitrary.otherinfo"))
                                .setMessage(attack),
                        getAlertThreshold());
            }
        }
    }

    private static void appendCacheBuster(HttpMessage msg) {
        try {
            URI uri = msg.getRequestHeader().getURI();
            String escapedQuery = uri.getEscapedQuery();
            String cacheBuster = "crimsonrules=" + Support.randomString(10);
            uri.setEscapedQuery(
                    escapedQuery == null || escapedQuery.isEmpty()
                            ? cacheBuster
                            : escapedQuery + "&" + cacheBuster);
        } catch (Exception e) {
            // A cache buster is best-effort; the probe is still valid without one.
        }
    }
}
