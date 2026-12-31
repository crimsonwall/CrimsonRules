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
import java.util.Locale;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/** Per-host request budget so a single scan cannot emit an unbounded number of probes. */
public final class RequestBudget {

    /** Counters of one scan. The key is the scan process, so a new scan starts from zero. */
    private static final Map<Object, Map<String, AtomicInteger>> SCANS = new WeakHashMap<>();

    /** Used for callers that do not belong to a scan. */
    private static final Object NO_SCAN = new Object();

    private static final Logger LOGGER = LogManager.getLogger(RequestBudget.class);

    private RequestBudget() {}

    public static boolean tryAcquire(String host) {
        return tryAcquire(NO_SCAN, host);
    }

    public static boolean tryAcquire(Object scan, String host) {
        int max = CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.get();
        if (max <= 0) {
            return true;
        }
        AtomicInteger counter = counter(scan, host);
        int current = counter.incrementAndGet();
        if (current > max) {
            // Keep one extra count, so that the warning is logged one time only.
            if (current == max + 1) {
                LOGGER.warn(
                        "Crimson Rules request budget of {} reached for {}. Probes are skipped.",
                        max,
                        host);
            } else {
                counter.decrementAndGet();
            }
            Diagnostics.budgetSkipped();
            return false;
        }
        return true;
    }

    private static synchronized AtomicInteger counter(Object scan, String host) {
        String key = host == null ? "" : host.toLowerCase(Locale.ROOT);
        return SCANS.computeIfAbsent(scan == null ? NO_SCAN : scan, k -> new ConcurrentHashMap<>())
                .computeIfAbsent(key, k -> new AtomicInteger());
    }

    public static int used(String host) {
        return Math.min(counter(NO_SCAN, host).get(), CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.get());
    }

    public static synchronized void clear() {
        SCANS.clear();
    }
}
