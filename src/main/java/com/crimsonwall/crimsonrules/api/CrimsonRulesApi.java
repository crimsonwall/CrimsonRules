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
package com.crimsonwall.crimsonrules.api;

import com.crimsonwall.crimsonrules.ExtensionCrimsonRules;
import com.crimsonwall.crimsonrules.config.CrimsonRulesConfig;
import com.crimsonwall.crimsonrules.config.CrimsonRulesParam;
import com.crimsonwall.crimsonrules.support.Diagnostics;
import com.crimsonwall.crimsonrules.support.OastSupport;
import com.crimsonwall.crimsonrules.support.RuleCatalog;
import com.crimsonwall.crimsonrules.support.RuleDefinitions;
import com.crimsonwall.crimsonrules.support.RuleSupport;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeSet;
import net.sf.json.JSONObject;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.zaproxy.zap.extension.api.ApiAction;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.extension.api.ApiImplementor;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.api.ApiResponseList;
import org.zaproxy.zap.extension.api.ApiResponseSet;
import org.zaproxy.zap.extension.api.ApiView;

/** API surface listing rules and managing opt-in switches. */
public final class CrimsonRulesApi extends ApiImplementor {

    private static final Logger LOGGER = LogManager.getLogger(CrimsonRulesApi.class);
    private static final String PREFIX = "crimsonrules";
    private final ExtensionCrimsonRules extension;

    public CrimsonRulesApi(ExtensionCrimsonRules extension) {
        this.extension = extension;
        addApiView(new ApiView("listRules"));
        addApiView(new ApiView("getConfig"));
        addApiView(new ApiView("getDiagnostics"));
        addApiAction(
                new ApiAction(
                        "setConfig",
                        new String[0],
                        new String[] {
                            "allowIntrusive",
                            "allowCachePoisoning",
                            "allowUploadProbes",
                            "allowWebShellCanaries",
                            "allowThirdPartyBuckets",
                            "thirdPartyBucketAllowlist",
                            "sharedProbeCache",
                            "maxRequestsPerHost"
                        }));
    }

    @Override
    public String getPrefix() {
        return PREFIX;
    }

    @Override
    public ApiResponse handleApiView(String name, JSONObject params) throws ApiException {
        if ("listRules".equals(name)) {
            ApiResponseList list = new ApiResponseList(name);
            for (RuleCatalog.RuleInfo info : RuleCatalog.RULES) {
                Map<String, String> item = new LinkedHashMap<>();
                item.put("id", String.valueOf(info.id()));
                item.put("className", info.className());
                item.put("messageKey", info.messageKey());
                item.put("family", info.family());
                item.put(
                        "name",
                        RuleSupport.msg("crimsonrules." + info.messageKey() + ".name"));
                RuleDefinitions.RuleDef def = RuleDefinitions.byId(info.id());
                if (def != null) {
                    item.put("source", "data");
                    item.put("loaded", "true");
                    item.put("risk", riskName(def.risk()));
                    item.put("confidence", confidenceName(def.confidence()));
                    item.put("category", String.valueOf(def.category()));
                    item.put("cwe", String.valueOf(def.cwe()));
                    item.put("wasc", String.valueOf(def.wasc()));
                    item.put("tags", String.join(",", def.tags()));
                    TreeSet<String> optIns = new TreeSet<>();
                    for (RuleDefinitions.Probe probe : def.probes()) {
                        if (probe.optIn() != null && !probe.optIn().isBlank()) {
                            optIns.add(probe.optIn());
                        }
                    }
                    item.put("optIn", String.join(",", optIns));
                } else {
                    item.put("source", "custom");
                    item.put("loaded", "true");
                }
                list.addItem(new ApiResponseSet<>("rule", item));
            }
            return list;
        }
        if ("getConfig".equals(name)) {
            Map<String, String> cfg = new LinkedHashMap<>();
            cfg.put("allowIntrusive", String.valueOf(CrimsonRulesConfig.ALLOW_INTRUSIVE.get()));
            cfg.put("allowCachePoisoning", String.valueOf(CrimsonRulesConfig.ALLOW_CACHE_POISONING.get()));
            cfg.put("allowUploadProbes", String.valueOf(CrimsonRulesConfig.ALLOW_UPLOAD_PROBES.get()));
            cfg.put("allowWebShellCanaries", String.valueOf(CrimsonRulesConfig.ALLOW_WEB_SHELL_CANARIES.get()));
            cfg.put("allowThirdPartyBuckets", String.valueOf(CrimsonRulesConfig.ALLOW_THIRD_PARTY_BUCKETS.get()));
            cfg.put(
                    "thirdPartyBucketAllowlist",
                    CrimsonRulesConfig.THIRD_PARTY_BUCKET_ALLOWLIST.get());
            cfg.put("sharedProbeCache", String.valueOf(CrimsonRulesConfig.SHARED_PROBE_CACHE.get()));
            cfg.put(
                    "maxRequestsPerHost",
                    String.valueOf(CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.get()));
            cfg.put("ruleCount", String.valueOf(RuleCatalog.RULES.size()));
            cfg.put("dataRuleCount", String.valueOf(RuleDefinitions.size()));
            return new ApiResponseSet<>(name, cfg);
        }
        if ("getDiagnostics".equals(name)) {
            Map<String, String> diag = new LinkedHashMap<>();
            for (Map.Entry<String, Long> e : Diagnostics.snapshot().entrySet()) {
                diag.put(e.getKey(), String.valueOf(e.getValue()));
            }
            diag.put("ruleCount", String.valueOf(RuleCatalog.RULES.size()));
            diag.put("dataRuleCount", String.valueOf(RuleDefinitions.size()));
            diag.put("probesSchemaVersion", String.valueOf(RuleDefinitions.schemaVersion()));
            diag.put(
                    "maxRequestsPerHost",
                    String.valueOf(CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.get()));
            diag.put("recentFailures", String.join(" | ", Diagnostics.recentFailures()));
            diag.put("oastAvailable", String.valueOf(OastSupport.available()));
            diag.put(
                    "oastService",
                    OastSupport.available() ? OastSupport.activeServiceName() : "none");
            return new ApiResponseSet<>(name, diag);
        }
        throw new ApiException(ApiException.Type.BAD_VIEW, name);
    }

    @Override
    public ApiResponse handleApiAction(String name, JSONObject params) throws ApiException {
        if (!"setConfig".equals(name)) {
            throw new ApiException(ApiException.Type.BAD_ACTION, name);
        }
        CrimsonRulesParam p = extension.getParam();
        if (p == null) {
            throw new ApiException(ApiException.Type.INTERNAL_ERROR, "Configuration not ready");
        }
        // Validate every supplied value before mutating anything.
        Boolean intrusive = optionalBoolean(params, "allowIntrusive");
        Boolean cachePoisoning = optionalBoolean(params, "allowCachePoisoning");
        Boolean uploadProbes = optionalBoolean(params, "allowUploadProbes");
        Boolean webShellCanaries = optionalBoolean(params, "allowWebShellCanaries");
        Boolean thirdPartyBuckets = optionalBoolean(params, "allowThirdPartyBuckets");
        Boolean sharedCache = optionalBoolean(params, "sharedProbeCache");
        String allowlist =
                params.has("thirdPartyBucketAllowlist")
                        ? String.valueOf(params.get("thirdPartyBucketAllowlist")).trim()
                        : null;
        Integer maxRequests =
                optionalInt(params, "maxRequestsPerHost", 0, 100000);
        Map<String, String> changed = new LinkedHashMap<>();
        if (intrusive != null) {
            changed.put("allowIntrusive", p.isAllowIntrusive() + " -> " + intrusive);
            p.setAllowIntrusive(intrusive);
        }
        if (cachePoisoning != null) {
            changed.put("allowCachePoisoning", p.isAllowCachePoisoning() + " -> " + cachePoisoning);
            p.setAllowCachePoisoning(cachePoisoning);
        }
        if (uploadProbes != null) {
            changed.put("allowUploadProbes", p.isAllowUploadProbes() + " -> " + uploadProbes);
            p.setAllowUploadProbes(uploadProbes);
        }
        if (webShellCanaries != null) {
            changed.put(
                    "allowWebShellCanaries",
                    p.isAllowWebShellCanaries() + " -> " + webShellCanaries);
            p.setAllowWebShellCanaries(webShellCanaries);
        }
        if (thirdPartyBuckets != null) {
            changed.put(
                    "allowThirdPartyBuckets",
                    p.isAllowThirdPartyBuckets() + " -> " + thirdPartyBuckets);
            p.setAllowThirdPartyBuckets(thirdPartyBuckets);
        }
        if (allowlist != null) {
            changed.put(
                    "thirdPartyBucketAllowlist",
                    p.getThirdPartyBucketAllowlist() + " -> " + allowlist);
            p.setThirdPartyBucketAllowlist(allowlist);
        }
        if (sharedCache != null) {
            changed.put("sharedProbeCache", p.isSharedProbeCache() + " -> " + sharedCache);
            p.setSharedProbeCache(sharedCache);
        }
        if (maxRequests != null) {
            changed.put(
                    "maxRequestsPerHost",
                    p.getMaxRequestsPerHost() + " -> " + maxRequests);
            p.setMaxRequestsPerHost(maxRequests);
        }
        LOGGER.info("Crimson Rules configuration updated via API: {}", changed);
        return handleApiView("getConfig", params);
    }

    private static Boolean optionalBoolean(JSONObject params, String key) throws ApiException {
        if (!params.has(key)) {
            return null;
        }
        Object value = params.get(key);
        if (value instanceof Boolean b) {
            return b;
        }
        if (value instanceof String s) {
            String normalized = s.trim().toLowerCase(java.util.Locale.ROOT);
            if ("true".equals(normalized)) {
                return Boolean.TRUE;
            }
            if ("false".equals(normalized)) {
                return Boolean.FALSE;
            }
        }
        throw new ApiException(
                ApiException.Type.BAD_FORMAT, key + " must be 'true' or 'false'");
    }

    private static Integer optionalInt(
            JSONObject params, String key, int min, int max) throws ApiException {
        if (!params.has(key)) {
            return null;
        }
        Object value = params.get(key);
        int parsed;
        try {
            if (value instanceof Number n) {
                parsed = n.intValue();
            } else {
                parsed = Integer.parseInt(String.valueOf(value).trim());
            }
        } catch (Exception e) {
            throw new ApiException(
                    ApiException.Type.BAD_FORMAT, key + " must be an integer");
        }
        if (parsed < min || parsed > max) {
            throw new ApiException(
                    ApiException.Type.BAD_FORMAT,
                    key + " must be between " + min + " and " + max);
        }
        return parsed;
    }

    private static String riskName(int risk) {
        return switch (risk) {
            case org.parosproxy.paros.core.scanner.Alert.RISK_INFO -> "info";
            case org.parosproxy.paros.core.scanner.Alert.RISK_LOW -> "low";
            case org.parosproxy.paros.core.scanner.Alert.RISK_HIGH -> "high";
            default -> "medium";
        };
    }

    private static String confidenceName(int confidence) {
        return switch (confidence) {
            case org.parosproxy.paros.core.scanner.Alert.CONFIDENCE_LOW -> "low";
            case org.parosproxy.paros.core.scanner.Alert.CONFIDENCE_HIGH -> "high";
            default -> "medium";
        };
    }
}
