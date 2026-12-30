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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.parosproxy.paros.network.HttpMessage;

/** Payload planning and response analysis for host header poisoning checks. */
public final class HostHeaderSupport {

    public enum Variant {
        HOST("host", "Host"),
        X_FORWARDED_HOST("x-forwarded-host", "X-Forwarded-Host"),
        X_HOST("x-host", "X-Host"),
        FORWARDED("forwarded", "Forwarded");

        private final String alertSuffix;
        private final String header;

        Variant(String alertSuffix, String header) {
            this.alertSuffix = alertSuffix;
            this.header = header;
        }

        public String alertSuffix() {
            return alertSuffix;
        }

        public String header() {
            return header;
        }
    }

    public record ProbePlan(
            String canaryHost,
            String refererCanary,
            String refererValue,
            Map<String, String> headers,
            Variant variant) {}

    private HostHeaderSupport() {}

    public static String originalHost(HttpMessage msg) {
        String host = msg.getRequestHeader().getHeader("Host");
        if (host != null && !host.isBlank()) {
            return host.trim();
        }
        String name = msg.getRequestHeader().getHostName();
        int port = msg.getRequestHeader().getHostPort();
        if (name == null) {
            return "";
        }
        boolean defaultPort =
                ("http".equalsIgnoreCase(msg.getRequestHeader().getURI().getScheme()) && port == 80)
                        || ("https".equalsIgnoreCase(msg.getRequestHeader().getURI().getScheme())
                                && port == 443);
        return defaultPort ? name : name + ":" + port;
    }

    public static ProbePlan plan(
            HttpMessage msg, Variant variant, String canaryHost, String refererCanary) {
        String realHost = originalHost(msg);
        String refererValue = "https://" + canaryHost + "/" + refererCanary;
        Map<String, String> headers = new LinkedHashMap<>();
        if (variant == Variant.FORWARDED) {
            headers.put("Forwarded", "host=" + canaryHost);
        } else {
            headers.put(variant.header(), canaryHost);
        }
        headers.put("Referer", refererValue);
        return new ProbePlan(canaryHost, refererCanary, refererValue, headers, variant);
    }

    public static String canaryHost(String originalHost) {
        String canary = Support.randomString(10).toLowerCase(Locale.ROOT);
        if (originalHost == null || originalHost.isBlank()) {
            return canary + ".invalid";
        }
        return canary + "." + originalHost;
    }

    /**
     * A host header reflection is only interesting when the response does not simply echo every
     * attacker-controlled header (checked with the independent Referer canary).
     */
    public static boolean isHostReflection(
            HttpMessage baseline, HttpMessage attack, ProbePlan plan) {
        if (attack == null || plan == null) {
            return false;
        }
        String attackText = Support.fullResponse(attack);
        if (!attackText.contains(plan.canaryHost())) {
            return false;
        }
        if (attackText.contains(plan.refererCanary())) {
            return false;
        }
        String baselineText = Support.fullResponse(baseline);
        return !baselineText.contains(plan.canaryHost());
    }

    public static boolean isStatusEquivalent(HttpMessage baseline, HttpMessage attack) {
        if (baseline == null || attack == null) {
            return false;
        }
        int base = Support.status(baseline);
        int got = Support.status(attack);
        return got > 0 && base > 0 && got == base;
    }

    public static List<Variant> variantsForStrength(int strengthOrdinal) {
        List<Variant> variants = new ArrayList<>();
        variants.add(Variant.HOST);
        variants.add(Variant.X_FORWARDED_HOST);
        if (strengthOrdinal >= 2) {
            variants.add(Variant.X_HOST);
        }
        if (strengthOrdinal >= 3) {
            variants.add(Variant.FORWARDED);
        }
        return variants;
    }
}
