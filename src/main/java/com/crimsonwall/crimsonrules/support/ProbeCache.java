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
package com.crimsonwall.crimsonrules.support;

import com.crimsonwall.crimsonrules.config.CrimsonRulesConfig;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.model.Context;

/** Short-lived per-process cache for safe unauthenticated GET probes. */
public final class ProbeCache {

    private record Entry(HttpMessage response, long expiresAt) {}

    private static final long TTL_MS = 60_000L;
    private static final int MAX_ENTRIES = 512;
    private static final Map<String, Entry> CACHE = new ConcurrentHashMap<>();

    private ProbeCache() {}

    public static String key(HttpMessage msg) {
        String url = msg.getRequestHeader().getURI().toString();
        return msg.getRequestHeader().getMethod()
                + " "
                + url
                + "|ctx="
                + contextKey(url)
                + "|headers="
                + msg.getRequestHeader().toString();
    }

    /** Context ids containing the URL, or empty when no ZAP model/session is available. */
    private static String contextKey(String url) {
        try {
            Model model = Model.getSingleton();
            if (model == null) {
                return "";
            }
            Session session = model.getSession();
            if (session == null) {
                return "";
            }
            List<Context> contexts = session.getContextsForUrl(url);
            if (contexts == null || contexts.isEmpty()) {
                return "";
            }
            return contexts.stream()
                    .map(c -> String.valueOf(c.getId()))
                    .sorted()
                    .collect(Collectors.joining(","));
        } catch (Exception e) {
            return "";
        }
    }

    public static HttpMessage get(String key) {
        if (!CrimsonRulesConfig.SHARED_PROBE_CACHE.get()) {
            return null;
        }
        Entry e = CACHE.get(key);
        if (e == null) {
            return null;
        }
        if (e.expiresAt() < System.currentTimeMillis()) {
            CACHE.remove(key, e);
            return null;
        }
        Diagnostics.cacheHit();
        return new HttpMessage(e.response());
    }

    public static void put(String key, HttpMessage response) {
        if (!CrimsonRulesConfig.SHARED_PROBE_CACHE.get() || response == null) {
            return;
        }
        if (response.getResponseBody().length() > 250_000) {
            return;
        }
        if (CACHE.size() >= MAX_ENTRIES) {
            CACHE.clear();
        }
        CACHE.put(key, new Entry(new HttpMessage(response), System.currentTimeMillis() + TTL_MS));
    }

    public static void clear() {
        CACHE.clear();
    }
}
