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
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Support;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.core.scanner.Plugin;
import org.parosproxy.paros.network.HttpMessage;

/** 60518 - Next.js middleware bypass header differential (CVE-2025-29927 class). */
public class NextjsMiddlewareBypassRule extends AbstractKeyedAppRule {

    public NextjsMiddlewareBypassRule() {
        super(
                60518,
                "nextjsmiddleware",
                Alert.RISK_HIGH,
                Alert.CONFIDENCE_MEDIUM,
                288,
                13,
                Category.MISC,
                "OWASP_2025_A06");
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        String baseText = Support.fullResponse(base).toLowerCase();
        if (!baseText.contains("_next/")
                && !baseText.contains("x-nextjs")
                && !baseText.contains("next.js")) {
            return;
        }
        String path;
        String query;
        try {
            path = base.getRequestHeader().getURI().getPath();
            query = base.getRequestHeader().getURI().getEscapedQuery();
        } catch (Exception e) {
            return;
        }
        String method = base.getRequestHeader().getMethod();
        HttpMessage baseline =
                doRequest(method, path, query, null, null, null, false, false, false, false);
        if (baseline == null) {
            return;
        }
        int baseStatus = Support.status(baseline);
        if (baseStatus < 300 || baseStatus == 404) {
            // Focus on protected/redirected endpoints where a bypass is observable.
            if (baseStatus != 401 && baseStatus != 403) {
                return;
            }
        }
        String baseBody = Support.compact(Support.body(baseline));
        String[] values = {
            "middleware:middleware:middleware:middleware:middleware",
            "src/middleware:src/middleware:src/middleware:src/middleware:src/middleware"
        };
        for (String value : values) {
            if (isStop()) {
                return;
            }
            HttpMessage attack =
                    doRequest(
                            method,
                            path,
                            query,
                            null,
                            null,
                            java.util.Map.of("x-middleware-subrequest", value),
                            false,
                            false,
                            false,
                            false);
            if (attack == null) {
                continue;
            }
            int status = Support.status(attack);
            String body = Support.compact(Support.body(attack));
            boolean bypass = (baseStatus == 401 || baseStatus == 403 || baseStatus == 302 || baseStatus == 307)
                    && status >= 200
                    && status < 300
                    && !body.equals(baseBody);
            if (bypass) {
                Thresholds.raise(
                        newAlert()
                                .setAlertRef("60518/middleware-bypass")
                                .setName(RuleSupport.msg(messageKey() + "alert.name"))
                                .setRisk(Alert.RISK_HIGH)
                                .setConfidence(Alert.CONFIDENCE_MEDIUM)
                                .setDescription(getDescription())
                                .setSolution(getSolution())
                                .setReference(getReference())
                                .setCweId(getCweId())
                                .setWascId(getWascId())
                                .setTags(getAlertTags())
                                .setAttack("x-middleware-subrequest: " + value)
                                .setEvidence("baseline status=" + baseStatus + ", attack status=" + status)
                                .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                                .setMessage(attack),
                        getAlertThreshold());
                return;
            }
        }
        if (!CrimsonRulesConfig.ALLOW_CACHE_POISONING.get()
                || getAttackStrength() != Plugin.AttackStrength.INSANE) {
            return;
        }
        checkCachePoisoning();
    }

    /** Opt-in isolated cache-poisoning differential using a throwaway path. */
    private void checkCachePoisoning() {
        String canaryHost = "crimsonnext-" + Support.randomString(8) + ".invalid";
        String path = "/crimsonnext-" + Support.randomString(12);
        HttpMessage attack =
                doRequest(
                        "GET",
                        path,
                        "",
                        null,
                        null,
                        java.util.Map.of("X-Forwarded-Host", canaryHost),
                        true,
                        false,
                        false,
                        false);
        if (attack == null || !Support.body(attack).contains(canaryHost)) {
            return;
        }
        HttpMessage replay = doRequest("GET", path, "", null, null, null, true, false, false, false);
        if (replay != null && Support.body(replay).contains(canaryHost)) {
            Thresholds.raise(
                    newAlert()
                            .setAlertRef("60518/cache-poisoning")
                            .setName(RuleSupport.msg(messageKey() + "cachepoison.name"))
                            .setRisk(Alert.RISK_HIGH)
                            .setConfidence(Alert.CONFIDENCE_MEDIUM)
                            .setDescription(RuleSupport.msg(messageKey() + "cachepoison.desc"))
                            .setSolution(getSolution())
                            .setReference(getReference())
                            .setCweId(getCweId())
                            .setWascId(getWascId())
                            .setTags(getAlertTags())
                            .setAttack("X-Forwarded-Host reflected and replayed from cache on isolated path " + path)
                            .setEvidence(canaryHost)
                            .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                            .setMessage(replay),
                    getAlertThreshold());
        }
    }
}
