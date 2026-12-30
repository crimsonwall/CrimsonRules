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

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Shared, bounded memory for rules. ZAP makes a new rule object for each message, so an instance
 * field cannot hold state.
 */
public final class Seen {

    private static final int MAX_ENTRIES = 10_000;

    private static final Map<String, Integer> COUNTS =
            new LinkedHashMap<>(256, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Integer> eldest) {
                    return size() > MAX_ENTRIES;
                }
            };

    private Seen() {}

    /** Adds one to the counter of a key and returns the new value. */
    public static synchronized int count(String key) {
        return COUNTS.merge(key, 1, Integer::sum);
    }

    /** True only for the first call with a key. */
    public static boolean first(String key) {
        return count(key) == 1;
    }

    public static synchronized void clear() {
        COUNTS.clear();
    }
}
