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

import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.parosproxy.paros.network.HttpMessage;

/** XML content-type conversion detection inspired by ActiveScan++'s code-path scan. */
public final class XmlSupport {

    private static final Pattern TAG_PATTERN = Pattern.compile("(?im)(<[a-z]+)");

    private XmlSupport() {}

    public static String fingerprint(HttpMessage msg) {
        if (msg == null) {
            return "";
        }
        StringBuilder tags = new StringBuilder();
        Matcher matcher = TAG_PATTERN.matcher(Support.body(msg));
        while (matcher.find()) {
            tags.append(matcher.group());
        }
        return Support.status(msg) + "|" + Support.contentType(msg) + "|" + tags;
    }

    public static boolean isXmlHandled(
            String baseFingerprint, String xmlFingerprint, String bogusFingerprint) {
        if (baseFingerprint == null
                || xmlFingerprint == null
                || bogusFingerprint == null
                || baseFingerprint.isEmpty()) {
            return false;
        }
        return !baseFingerprint.equals(xmlFingerprint)
                && !xmlFingerprint.equals(bogusFingerprint);
    }

    public static boolean isAlreadyXml(String contentType) {
        return contentType != null && contentType.toLowerCase(java.util.Locale.ROOT).contains("xml");
    }
}
