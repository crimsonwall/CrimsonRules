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

import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Process-wide opt-in switches used by intrusive/dual-use rules. Defaults are
 * safe/off; ZAP options or the API can change them through the extension.
 */
public final class CrimsonRulesConfig {

    public static final AtomicBoolean ALLOW_INTRUSIVE = new AtomicBoolean(false);
    public static final AtomicBoolean ALLOW_CACHE_POISONING = new AtomicBoolean(false);
    public static final AtomicBoolean ALLOW_UPLOAD_PROBES = new AtomicBoolean(false);
    public static final AtomicBoolean ALLOW_WEB_SHELL_CANARIES = new AtomicBoolean(false);
    public static final AtomicBoolean ALLOW_THIRD_PARTY_BUCKETS = new AtomicBoolean(false);
    public static final AtomicBoolean SHARED_PROBE_CACHE = new AtomicBoolean(true);
    public static final AtomicReference<String> THIRD_PARTY_BUCKET_ALLOWLIST =
            new AtomicReference<>("");
    public static final AtomicInteger MAX_REQUESTS_PER_HOST = new AtomicInteger(400);

    private CrimsonRulesConfig() {}

    public static boolean thirdPartyHostAllowed(String host) {
        if (host == null || host.isBlank()) {
            return false;
        }
        String target = host.toLowerCase(Locale.ROOT).trim();
        String raw = THIRD_PARTY_BUCKET_ALLOWLIST.get();
        if (raw == null || raw.isBlank()) {
            return false;
        }
        for (String entry : raw.split("[,\\s]+")) {
            String allowed = entry.toLowerCase(Locale.ROOT).trim();
            if (allowed.isEmpty()) {
                continue;
            }
            if (target.equals(allowed) || target.endsWith("." + allowed)) {
                return true;
            }
        }
        return false;
    }

    public static void apply(
            boolean intrusive,
            boolean cachePoisoning,
            boolean uploadProbes,
            boolean webShellCanaries,
            boolean thirdPartyBuckets,
            boolean sharedCache) {
        ALLOW_INTRUSIVE.set(intrusive);
        ALLOW_CACHE_POISONING.set(cachePoisoning);
        ALLOW_UPLOAD_PROBES.set(uploadProbes);
        ALLOW_WEB_SHELL_CANARIES.set(webShellCanaries);
        ALLOW_THIRD_PARTY_BUCKETS.set(thirdPartyBuckets);
        SHARED_PROBE_CACHE.set(sharedCache);
    }
}
