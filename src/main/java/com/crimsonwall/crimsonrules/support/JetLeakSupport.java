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

import org.parosproxy.paros.network.HttpMessage;

/** CVE-2015-2080 (JetLeak) response signature detection. */
public final class JetLeakSupport {

    // ZAP trims leading/trailing control characters from header values, so keep the NUL inside
    // printable characters. Jetty still rejects the request with the CVE-2015-2080 signature.
    public static final String NULL_REFERER = "x\u0000y";

    private JetLeakSupport() {}

    public static boolean isVulnerableResponse(String response) {
        if (response == null) {
            return false;
        }
        return response.contains("400 Illegal character 0x0 in state")
                && response.contains("<<<");
    }

    // Jetty puts the signature in the status line.
    // A front end can move the text to the body, so also read the body of a 400 reply.
    // A normal page can quote the text. So do not read the body for other status codes.
    public static boolean isVulnerableResponse(HttpMessage msg) {
        return isVulnerableResponse(searchText(msg));
    }

    // Returns the part of the reply that can hold the signature.
    private static String searchText(HttpMessage msg) {
        return Support.status(msg) == 400
                ? Support.fullResponse(msg)
                : Support.headersAndStatus(msg);
    }

    public static String prefix(HttpMessage msg) {
        String text = Support.fullResponse(msg);
        return text.length() <= 200 ? text : text.substring(0, 200);
    }

    public static String evidence(HttpMessage msg) {
        return Support.snippetAround(searchText(msg), "400 Illegal character 0x0 in state", 80);
    }
}
