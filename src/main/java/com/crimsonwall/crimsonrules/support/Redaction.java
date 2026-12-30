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

import java.util.regex.Pattern;

/** Shared evidence/text redaction for secrets that must never appear in alerts. */
public final class Redaction {

    private static final Pattern[] PATTERNS = {
        Pattern.compile("(?i)(authorization\\s*[:=]\\s*)(bearer|basic|digest|negotiate|ntlm)\\s+[^\\s,;]+"),
        Pattern.compile("(?i)(bearer\\s+)[A-Za-z0-9._~+/-]{12,}=*"),
        Pattern.compile("(?i)(cookie\\s*[:=]\\s*)[^\\r\\n]+"),
        Pattern.compile("(?i)([\"']?(?:password|passwd|pwd|secret|client[_-]?secret|refresh[_-]?token|id[_-]?token|token|api[_-]?key|access[_-]?key|private[_-]?key)[\"']?\\s*[:=]\\s*[\"']?)[^\\s\"'&,;}]{3,}"),
        Pattern.compile("(?is)(<saml:Assertion\\b[^>]*>).*?(</saml:Assertion>)"),
        Pattern.compile("(?is)(<((?:[A-Za-z0-9_-]+:)?(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|private[_-]?key|signaturevalue))[^>]*>)[^<]*(</\\2>)"),
        Pattern.compile("eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{4,}"),
        Pattern.compile("(?i)(sig=)[A-Za-z0-9%+/=_-]{8,}"),
        Pattern.compile("ENC\\s+[A-Za-z0-9+/=_-]{6,}"),
        Pattern.compile("AIza[0-9A-Za-z_-]{20,}")
    };

    private Redaction() {}

    public static String redact(String text) {
        if (text == null) {
            return "";
        }
        String out = text;
        out = PATTERNS[0].matcher(out).replaceAll("$1[redacted]");
        out = PATTERNS[1].matcher(out).replaceAll("$1[redacted]");
        out = PATTERNS[2].matcher(out).replaceAll("$1[redacted]");
        out = PATTERNS[3].matcher(out).replaceAll("$1[redacted]");
        out = PATTERNS[4].matcher(out).replaceAll("$1[redacted-saml-assertion]$2");
        out = PATTERNS[5].matcher(out).replaceAll("$1[redacted]$3");
        out = PATTERNS[6].matcher(out).replaceAll("[redacted-jwt]");
        out = PATTERNS[7].matcher(out).replaceAll("$1[redacted]");
        out = PATTERNS[8].matcher(out).replaceAll("ENC [redacted]");
        out = PATTERNS[9].matcher(out).replaceAll("AIza...[redacted]");
        return out;
    }

    public static String truncate(String text, int max) {
        if (text == null) {
            return "";
        }
        return text.length() <= max ? text : text.substring(0, max);
    }
}
