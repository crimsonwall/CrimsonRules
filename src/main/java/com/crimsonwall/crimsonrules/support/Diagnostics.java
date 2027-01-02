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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/** Lightweight process-wide counters for probe diagnostics and API reporting. */
public final class Diagnostics {

    private static final AtomicLong REQUESTS = new AtomicLong();
    private static final AtomicLong FAILURES = new AtomicLong();
    private static final AtomicLong CACHE_HITS = new AtomicLong();
    private static final AtomicLong BUDGET_SKIPS = new AtomicLong();
    private static final AtomicLong OAST_PAYLOADS = new AtomicLong();
    private static final int MAX_RECENT_FAILURES = 20;
    private static final Deque<String> RECENT_FAILURES = new ArrayDeque<>();

    private Diagnostics() {}

    public static void requestSent() {
        REQUESTS.incrementAndGet();
    }

    public static void requestFailed() {
        FAILURES.incrementAndGet();
    }

    public static void cacheHit() {
        CACHE_HITS.incrementAndGet();
    }

    public static void budgetSkipped() {
        BUDGET_SKIPS.incrementAndGet();
    }

    /** Counts one out-of-band (OOB) callback payload obtained from the "oast" add-on. */
    public static void oastPayloadRequested() {
        OAST_PAYLOADS.incrementAndGet();
    }

    public static synchronized void recordFailure(String detail) {
        if (detail == null || detail.isBlank()) {
            return;
        }
        String trimmed = detail.length() > 240 ? detail.substring(0, 240) : detail;
        RECENT_FAILURES.addFirst(trimmed);
        while (RECENT_FAILURES.size() > MAX_RECENT_FAILURES) {
            RECENT_FAILURES.removeLast();
        }
    }

    public static synchronized List<String> recentFailures() {
        return new ArrayList<>(RECENT_FAILURES);
    }

    public static Map<String, Long> snapshot() {
        Map<String, Long> out = new LinkedHashMap<>();
        out.put("probeRequests", REQUESTS.get());
        out.put("probeFailures", FAILURES.get());
        out.put("cacheHits", CACHE_HITS.get());
        out.put("budgetSkipped", BUDGET_SKIPS.get());
        out.put("oastPayloadsRequested", OAST_PAYLOADS.get());
        return out;
    }

    public static synchronized void reset() {
        REQUESTS.set(0);
        FAILURES.set(0);
        CACHE_HITS.set(0);
        BUDGET_SKIPS.set(0);
        OAST_PAYLOADS.set(0);
        RECENT_FAILURES.clear();
    }
}
