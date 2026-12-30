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
package com.crimsonwall.crimsonrules.config;

import org.parosproxy.paros.common.AbstractParam;

/** Persistent opt-in settings for CrimsonRules, stored under the crimsonrules node. */
public class CrimsonRulesParam extends AbstractParam {

    private static final String BASE = "crimsonrules";
    private static final String INTRUSIVE = BASE + ".allowIntrusive";
    private static final String CACHE_POISONING = BASE + ".allowCachePoisoning";
    private static final String UPLOAD_PROBES = BASE + ".allowUploadProbes";
    private static final String WEB_SHELL_CANARIES = BASE + ".allowWebShellCanaries";
    private static final String THIRD_PARTY_BUCKETS = BASE + ".allowThirdPartyBuckets";
    private static final String SHARED_CACHE = BASE + ".sharedProbeCache";
    private static final String THIRD_PARTY_ALLOWLIST = BASE + ".thirdPartyBucketAllowlist";
    private static final String MAX_REQUESTS_PER_HOST = BASE + ".maxRequestsPerHost";

    @Override
    protected void parse() {
        var c = getConfig();
        CrimsonRulesConfig.apply(
                c.getBoolean(INTRUSIVE, false),
                c.getBoolean(CACHE_POISONING, false),
                c.getBoolean(UPLOAD_PROBES, false),
                c.getBoolean(WEB_SHELL_CANARIES, false),
                c.getBoolean(THIRD_PARTY_BUCKETS, false),
                c.getBoolean(SHARED_CACHE, true));
        CrimsonRulesConfig.THIRD_PARTY_BUCKET_ALLOWLIST.set(
                c.getString(THIRD_PARTY_ALLOWLIST, ""));
        CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.set(
                Math.max(0, c.getInt(MAX_REQUESTS_PER_HOST, 400)));
    }

    public boolean isAllowIntrusive() {
        return CrimsonRulesConfig.ALLOW_INTRUSIVE.get();
    }

    public void setAllowIntrusive(boolean value) {
        getConfig().setProperty(INTRUSIVE, value);
        CrimsonRulesConfig.ALLOW_INTRUSIVE.set(value);
    }

    public boolean isAllowCachePoisoning() {
        return CrimsonRulesConfig.ALLOW_CACHE_POISONING.get();
    }

    public void setAllowCachePoisoning(boolean value) {
        getConfig().setProperty(CACHE_POISONING, value);
        CrimsonRulesConfig.ALLOW_CACHE_POISONING.set(value);
    }

    public boolean isAllowUploadProbes() {
        return CrimsonRulesConfig.ALLOW_UPLOAD_PROBES.get();
    }

    public void setAllowUploadProbes(boolean value) {
        getConfig().setProperty(UPLOAD_PROBES, value);
        CrimsonRulesConfig.ALLOW_UPLOAD_PROBES.set(value);
    }

    public boolean isAllowWebShellCanaries() {
        return CrimsonRulesConfig.ALLOW_WEB_SHELL_CANARIES.get();
    }

    public void setAllowWebShellCanaries(boolean value) {
        getConfig().setProperty(WEB_SHELL_CANARIES, value);
        CrimsonRulesConfig.ALLOW_WEB_SHELL_CANARIES.set(value);
    }

    public boolean isAllowThirdPartyBuckets() {
        return CrimsonRulesConfig.ALLOW_THIRD_PARTY_BUCKETS.get();
    }

    public void setAllowThirdPartyBuckets(boolean value) {
        getConfig().setProperty(THIRD_PARTY_BUCKETS, value);
        CrimsonRulesConfig.ALLOW_THIRD_PARTY_BUCKETS.set(value);
    }

    public boolean isSharedProbeCache() {
        return CrimsonRulesConfig.SHARED_PROBE_CACHE.get();
    }

    public void setSharedProbeCache(boolean value) {
        getConfig().setProperty(SHARED_CACHE, value);
        CrimsonRulesConfig.SHARED_PROBE_CACHE.set(value);
    }

    public String getThirdPartyBucketAllowlist() {
        String value = CrimsonRulesConfig.THIRD_PARTY_BUCKET_ALLOWLIST.get();
        return value == null ? "" : value;
    }

    public void setThirdPartyBucketAllowlist(String value) {
        String normalized = value == null ? "" : value.trim();
        getConfig().setProperty(THIRD_PARTY_ALLOWLIST, normalized);
        CrimsonRulesConfig.THIRD_PARTY_BUCKET_ALLOWLIST.set(normalized);
    }

    public int getMaxRequestsPerHost() {
        return CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.get();
    }

    public void setMaxRequestsPerHost(int value) {
        int normalized = Math.max(0, value);
        getConfig().setProperty(MAX_REQUESTS_PER_HOST, normalized);
        CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.set(normalized);
    }
}
