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
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/** Per-host request budget so a single scan cannot emit an unbounded number of probes. */
public final class RequestBudget {

    private static final Map<String, AtomicInteger> COUNTS = new ConcurrentHashMap<>();

    private RequestBudget() {}

    public static boolean tryAcquire(String host) {
        int max = CrimsonRulesConfig.MAX_REQUESTS_PER_HOST.get();
        if (max <= 0) {
            return true;
        }
        String key = host == null ? "" : host.toLowerCase(Locale.ROOT);
        AtomicInteger counter = COUNTS.computeIfAbsent(key, k -> new AtomicInteger());
        int current = counter.incrementAndGet();
        if (current > max) {
            counter.decrementAndGet();
            Diagnostics.budgetSkipped();
            return false;
        }
        return true;
    }

    public static int used(String host) {
        AtomicInteger counter =
                COUNTS.get(host == null ? "" : host.toLowerCase(Locale.ROOT));
        return counter == null ? 0 : counter.get();
    }

    public static void clear() {
        COUNTS.clear();
    }
}
