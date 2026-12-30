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
import java.util.List;
import java.util.Locale;

/**
 * Language-specific blind code-injection payloads. Generic shell metacharacter timing payloads are
 * intentionally omitted because ZAP's CommandInjectionTimingScanRule already covers them; these
 * payloads target interpreter APIs that do not require shell metacharacters.
 */
public final class BlindCodeInjectionSupport {

    public record Payload(String language, String template) {
        public String render(int seconds) {
            return template.replace("{S}", Integer.toString(seconds));
        }
    }

    private static final List<Payload> PAYLOADS =
            List.of(
                    new Payload("php", "';system('sleep {S}');//"),
                    new Payload("php", "\";system('sleep {S}');//"),
                    new Payload("php", "system('sleep {S}')"),
                    new Payload("perl", "|sleep {S}"),
                    new Payload("perl", "/bin/sleep {S}|"),
                    new Payload("ruby", "|sleep {S}"),
                    new Payload(
                            "ruby",
                            "|sleep {S} & ping -n {S} localhost & ping -c {S} localhost"),
                    new Payload(
                            "java",
                            "${(new java.io.BufferedReader(new java.io.InputStreamReader(((new java.lang.ProcessBuilder(new java.lang.String[]{\"sleep\",\"{S}\"})).start()).getInputStream()))).readLine()}"),
                    new Payload(
                            "java",
                            "${''.getClass().forName('java.lang.Thread').sleep({S}000)}"));

    private BlindCodeInjectionSupport() {}

    public static List<Payload> payloadsFor(String path) {
        String ext = extension(path);
        List<String> langs = languagesForExtension(ext);
        List<Payload> out = new ArrayList<>();
        for (Payload payload : PAYLOADS) {
            if (langs.isEmpty() || langs.contains(payload.language())) {
                out.add(payload);
            }
        }
        if (out.isEmpty()) {
            out.addAll(PAYLOADS);
        }
        return out;
    }

    public static String extension(String path) {
        if (path == null) {
            return "";
        }
        String clean = path;
        int semi = clean.indexOf(';');
        if (semi >= 0) {
            clean = clean.substring(0, semi);
        }
        int slash = clean.lastIndexOf('/');
        int dot = clean.lastIndexOf('.');
        if (dot > slash && dot >= 0) {
            return clean.substring(dot + 1).toLowerCase(Locale.ROOT);
        }
        return "";
    }

    public static List<String> languagesForExtension(String ext) {
        return switch (ext == null ? "" : ext.toLowerCase(Locale.ROOT)) {
            case "php", "php3", "php4", "php5", "phtml" -> List.of("php");
            case "pl", "pm", "cgi" -> List.of("perl");
            case "rb", "erb" -> List.of("ruby");
            case "jsp", "jspx", "do", "action", "java" -> List.of("java");
            case "asp", "aspx", "ashx", "asmx" -> List.of();
            default -> List.of();
        };
    }

    public static boolean looksDelayed(long attackMillis, long controlMillis, int sleepSeconds) {
        long target = sleepSeconds * 1000L;
        long margin = Math.min(1000L, Math.max(250L, target / 4L));
        return attackMillis >= target - margin && controlMillis + (target - margin) < attackMillis;
    }
}
