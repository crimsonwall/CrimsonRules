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
import com.crimsonwall.crimsonrules.support.Thresholds;
import com.crimsonwall.crimsonrules.support.RuleDefinitions;
import com.crimsonwall.crimsonrules.support.RuleDefinitions.Probe;
import com.crimsonwall.crimsonrules.support.RuleDefinitions.RuleDef;
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Support;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;

/** Generic host-level probe engine backed by resources/probes.json. */
public abstract class AbstractJsonHostRule extends AbstractCrimsonHostRule {

    private static final Logger LOGGER = LogManager.getLogger(AbstractJsonHostRule.class);
    private static final Set<String> WARNED = ConcurrentHashMap.newKeySet();

    private final int pluginId;
    private final String key;
    private final RuleDef def;

    protected AbstractJsonHostRule(int pluginId, String key) {
        this.pluginId = pluginId;
        this.key = key;
        this.def = RuleDefinitions.get(key);
        if ((this.def == null || this.def.probes().isEmpty()) && WARNED.add(key)) {
            LOGGER.warn(
                    "Crimson Rules data-driven rule {} has no loaded probe definition; it will not run",
                    key);
        }
    }

    protected String messageKey() {
        return "crimsonrules." + key + ".";
    }

    @Override
    public int getId() {
        return pluginId;
    }

    @Override
    public String getName() {
        return RuleSupport.msg(messageKey() + "name");
    }

    @Override
    public String getDescription() {
        return RuleSupport.msg(messageKey() + "desc");
    }

    @Override
    public String getSolution() {
        return RuleSupport.msg(messageKey() + "soln");
    }

    @Override
    public String getReference() {
        return RuleSupport.msg(messageKey() + "refs");
    }

    @Override
    public int getRisk() {
        return def == null ? Alert.RISK_MEDIUM : def.risk();
    }

    @Override
    public int getCategory() {
        return def == null ? org.parosproxy.paros.core.scanner.Category.MISC : def.category();
    }

    @Override
    public int getCweId() {
        return def == null ? 200 : def.cwe();
    }

    @Override
    public int getWascId() {
        return def == null ? 13 : def.wasc();
    }

    @Override
    public Map<String, String> getAlertTags() {
        if (def == null || def.tags().isEmpty()) {
            return Map.of("OWASP_2025_A06", "");
        }
        return RuleSupport.tags(def.tags().toArray(new String[0]));
    }

    @Override
    public List<Alert> getExampleAlerts() {
        Probe p = def == null || def.probes().isEmpty() ? null : def.probes().get(0);
        return List.of(
                newAlert()
                        .setConfidence(p == null ? Alert.CONFIDENCE_MEDIUM : p.confidence())
                        .setRisk(p == null ? Alert.RISK_MEDIUM : p.risk())
                        .setName(p == null || p.name().isBlank() ? getName() : p.name())
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setEvidence("example evidence")
                        .build());
    }

    @Override
    public void scan() {
        if (def == null || def.probes().isEmpty()) {
            return;
        }
        int strength = Support.level(getAttackStrength());
        for (Probe p : def.probes()) {
            if (isStop()) {
                return;
            }
            if (strength < p.minStrength()) {
                continue;
            }
            if (!optInAllowed(p.optIn())) {
                continue;
            }
            boolean cacheable =
                    p.stripAuth()
                            && p.headers().isEmpty()
                            && (p.body() == null || p.body().isEmpty())
                            && (p.contentType() == null || p.contentType().isEmpty())
                            && "GET".equalsIgnoreCase(p.method())
                            && !p.followRedirects();
            HttpMessage msg =
                    doRequest(
                            p.method(),
                            p.path(),
                            p.query(),
                            p.body(),
                            p.contentType(),
                            p.headers(),
                            p.stripAuth(),
                            p.escapedPath(),
                            p.relative(),
                            p.followRedirects(),
                            cacheable);
            if (msg == null || !RuleSupport.matchesProbe(p, msg)) {
                continue;
            }
            // A body match means nothing when a random path gives the same match.
            if (p.bodyRegex() != null
                    && matchesRandomPath(
                            msg,
                            p.controlPath(),
                            p.controlQuery(),
                            p.headers(),
                            p.stripAuth(),
                            p.followRedirects(),
                            other -> RuleSupport.matchesProbe(p, other))) {
                continue;
            }
            String body = Support.body(msg);
            String headers = Support.headersAndStatus(msg);
            String match =
                    RuleSupport.matched(p.bodyRegex(), body);
            if (match == null) {
                match = RuleSupport.matched(p.headerRegex(), headers);
            }
            String evidence =
                    RuleSupport.evidenceFor(
                            msg,
                            p.evidenceRegex(),
                            match == null ? RuleSupport.requestTarget(msg) : match);
            String otherInfo =
                    p.otherInfo().isBlank()
                            ? RuleSupport.msg(messageKey() + "otherinfo")
                            : p.otherInfo();
            String name = p.name().isBlank() ? getName() : p.name();
            Thresholds.raise(
                    newAlert()
                            .setAlertRef(
                                    pluginId
                                            + (p.ref().isBlank() ? "" : "/" + p.ref()))
                            .setName(name)
                            .setRisk(p.risk())
                            .setConfidence(p.confidence())
                            .setDescription(getDescription())
                            .setSolution(getSolution())
                            .setReference(getReference())
                            .setCweId(getCweId())
                            .setWascId(getWascId())
                            .setTags(getAlertTags())
                            .setAttack(RuleSupport.requestTarget(msg))
                            .setEvidence(evidence)
                            .setOtherInfo(otherInfo)
                            .setMessage(msg),
                    getAlertThreshold());
        }
    }

    private static boolean optInAllowed(String optIn) {
        if (optIn == null || optIn.isBlank()) {
            return true;
        }
        return switch (optIn) {
            case "allowIntrusive" -> CrimsonRulesConfig.ALLOW_INTRUSIVE.get();
            case "allowCachePoisoning" -> CrimsonRulesConfig.ALLOW_CACHE_POISONING.get();
            case "allowUploadProbes" -> CrimsonRulesConfig.ALLOW_UPLOAD_PROBES.get();
            case "allowWebShellCanaries" -> CrimsonRulesConfig.ALLOW_WEB_SHELL_CANARIES.get();
            case "allowThirdPartyBuckets" -> CrimsonRulesConfig.ALLOW_THIRD_PARTY_BUCKETS.get();
            default -> true;
        };
    }
}
