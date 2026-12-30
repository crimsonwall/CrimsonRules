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

/** Payload and detection logic for Edge Side Include injection testing. */
public final class EsiSupport {

    public record Probe(String payload, String expected) {}

    private EsiSupport() {}

    public static Probe createProbe() {
        String first = Support.randomString(6);
        String second = Support.randomString(6);
        String third = Support.randomString(6);
        String payload = first + "<!--esi-->" + second + "<!--esx-->" + third;
        String expected = first + second + "<!--esx-->" + third;
        return new Probe(payload, expected);
    }

    public static boolean isProcessed(String baselineBody, String attackBody, Probe probe) {
        if (baselineBody == null || attackBody == null || probe == null) {
            return false;
        }
        if (baselineBody.contains(probe.expected())) {
            return false;
        }
        return attackBody.contains(probe.expected());
    }
}
