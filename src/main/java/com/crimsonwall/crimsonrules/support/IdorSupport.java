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

/** Identifier classification and tampering helpers for rule 60568. */
public final class IdorSupport {

    private static final Pattern UUID =
            Pattern.compile(
                    "(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");
    private static final Pattern OPAQUE = Pattern.compile("^[A-Za-z0-9_+\\-/=.~]{6,64}$");

    private IdorSupport() {}

    public static boolean isUuid(String value) {
        return value != null && UUID.matcher(value).matches();
    }

    public static boolean isOpaqueId(String value) {
        if (value == null
                || !OPAQUE.matcher(value).matches()
                || value.contains(".")
                || !value.matches(".*[0-9].*")
                || !value.matches(".*[A-Za-z].*")) {
            return false;
        }
        return true;
    }

    public static String tamperUuid(String value) {
        if (!isUuid(value)) {
            return null;
        }
        char last = value.charAt(value.length() - 1);
        char replacement = last == '0' ? '1' : '0';
        return value.substring(0, value.length() - 1) + replacement;
    }

    public static String tamperOpaque(String value) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        char[] chars = value.toCharArray();
        for (int i = chars.length - 1; i >= 0; i--) {
            char current = chars[i];
            char replacement = 0;
            if (Character.isDigit(current)) {
                replacement = current == '0' ? '1' : '0';
            } else if (Character.isLetter(current)) {
                replacement =
                        Character.isUpperCase(current)
                                ? (current == 'A' ? 'B' : 'A')
                                : (current == 'a' ? 'b' : 'a');
            }
            if (replacement != 0) {
                chars[i] = replacement;
                return new String(chars);
            }
        }
        return null;
    }
}
