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

/** Detection helpers for PHP2Shell (CVE-2026-109618 / CVE-2026-109619). */
public final class Php2ShellSupport {

    public static final String INVALID_SESSION_COOKIE = "PHPSESSID=_";
    public static final String UPLOAD_PROGRESS_FIELD = "PHP_SESSION_UPLOAD_PROGRESS";

    private Php2ShellSupport() {}

    public static boolean hasSessionProbeSignature(String responseBody) {
        if (responseBody == null) {
            return false;
        }
        return responseBody.contains("Session ID is too long or contains illegal characters")
                && responseBody.contains("Failed to read session data")
                && responseBody.contains("Failed to write session data");
    }

    public static String multipartBody(String boundary) {
        return "--"
                + boundary
                + "\r\nContent-Disposition: form-data; name=\""
                + UPLOAD_PROGRESS_FIELD
                + "\"\r\n\r\n"
                + Support.randomString(16)
                + "\r\n--"
                + boundary
                + "\r\nContent-Disposition: form-data; name=\"f\"; filename=\""
                + Support.randomString(8)
                + ".txt\"\r\nContent-Type: text/plain\r\n\r\n1\r\n--"
                + boundary
                + "--\r\n";
    }
}
