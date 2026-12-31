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

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;

/** Shared helpers for active/passive rule implementations. */
public final class RuleSupport {

    private RuleSupport() {}

    /** Request headers that carry a credential. All anonymous requests remove these headers. */
    public static final List<String> CREDENTIAL_HEADERS =
            List.of(
                    HttpHeader.AUTHORIZATION,
                    HttpHeader.COOKIE,
                    "Proxy-Authorization",
                    "X-API-Key",
                    "X-Auth-Token");

    /** Removes all credential headers from the request. */
    public static void removeCredentials(HttpMessage msg) {
        for (String name : CREDENTIAL_HEADERS) {
            msg.getRequestHeader().setHeader(name, null);
        }
    }

    public static String msg(String key) {
        if (Constant.messages == null) {
            return key;
        }
        return Constant.messages.getString(key);
    }

    public static String msg(String key, Object... args) {
        if (Constant.messages == null) {
            return key;
        }
        try {
            return Constant.messages.getString(key, args);
        } catch (Exception e) {
            return Constant.messages.getString(key);
        }
    }

    public static Map<String, String> tags(String... keys) {
        Map<String, String> tags = new HashMap<>();
        if (keys != null) {
            for (String k : keys) {
                if (k != null && !k.isBlank()) {
                    tags.put(k, "");
                }
            }
        }
        return tags;
    }

    public static int risk(String value) {
        if (value == null) {
            return org.parosproxy.paros.core.scanner.Alert.RISK_MEDIUM;
        }
        return switch (value.toLowerCase(java.util.Locale.ROOT)) {
            case "info", "informational" -> org.parosproxy.paros.core.scanner.Alert.RISK_INFO;
            case "low" -> org.parosproxy.paros.core.scanner.Alert.RISK_LOW;
            case "high" -> org.parosproxy.paros.core.scanner.Alert.RISK_HIGH;
            default -> org.parosproxy.paros.core.scanner.Alert.RISK_MEDIUM;
        };
    }

    public static int confidence(String value) {
        if (value == null) {
            return org.parosproxy.paros.core.scanner.Alert.CONFIDENCE_MEDIUM;
        }
        return switch (value.toLowerCase(java.util.Locale.ROOT)) {
            case "low" -> org.parosproxy.paros.core.scanner.Alert.CONFIDENCE_LOW;
            case "high" -> org.parosproxy.paros.core.scanner.Alert.CONFIDENCE_HIGH;
            default -> org.parosproxy.paros.core.scanner.Alert.CONFIDENCE_MEDIUM;
        };
    }

    public static int category(String value) {
        if (value == null) {
            return org.parosproxy.paros.core.scanner.Category.MISC;
        }
        return switch (value.toLowerCase(java.util.Locale.ROOT)) {
            case "injection" -> org.parosproxy.paros.core.scanner.Category.INJECTION;
            case "info", "info_gather", "information" -> org.parosproxy.paros.core.scanner.Category.INFO_GATHER;
            case "browser" -> org.parosproxy.paros.core.scanner.Category.BROWSER;
            case "server" -> org.parosproxy.paros.core.scanner.Category.SERVER;
            default -> org.parosproxy.paros.core.scanner.Category.MISC;
        };
    }

    public static String baseDir(HttpMessage base) {
        String path = "";
        try {
            path = base.getRequestHeader().getURI().getPath();
        } catch (Exception e) {
            return "/";
        }
        if (path == null || path.isEmpty()) {
            return "/";
        }
        int slash = path.lastIndexOf('/');
        if (slash < 0) {
            return "/";
        }
        return path.substring(0, slash + 1);
    }

    public static void prepare(
            HttpMessage base,
            HttpMessage msg,
            String method,
            String path,
            String query,
            String body,
            String contentType,
            Map<String, String> headers,
            boolean stripAuth,
            boolean escapedPath,
            boolean relative) {
        String effectivePath = path == null ? "" : path;
        if (relative && !effectivePath.startsWith("/")) {
            effectivePath = baseDir(base) + effectivePath;
        }
        if (effectivePath.isEmpty()) {
            try {
                effectivePath = base.getRequestHeader().getURI().getPath();
            } catch (Exception e) {
                effectivePath = "/";
            }
        }
        try {
            if (escapedPath) {
                msg.getRequestHeader().getURI().setEscapedPath(effectivePath);
            } else {
                msg.getRequestHeader().getURI().setPath(effectivePath);
            }
            msg.getRequestHeader().getURI().setEscapedQuery(query == null ? "" : query);
        } catch (Exception ignored) {
            // Keep the original URI if the probe path cannot be applied.
        }
        if (method != null && !method.isBlank()) {
            msg.getRequestHeader().setMethod(method.toUpperCase(java.util.Locale.ROOT));
        }
        if (stripAuth) {
            removeCredentials(msg);
        }
        if (headers != null) {
            for (Map.Entry<String, String> e : headers.entrySet()) {
                msg.getRequestHeader().setHeader(e.getKey(), e.getValue());
            }
        }
        if (contentType != null && !contentType.isBlank()) {
            msg.getRequestHeader().setHeader(HttpHeader.CONTENT_TYPE, contentType);
        }
        if (body != null) {
            msg.getRequestBody().setBody(body);
        } else if (msg.getRequestHeader().getMethod().equalsIgnoreCase("GET")
                || msg.getRequestHeader().getMethod().equalsIgnoreCase("HEAD")) {
            msg.getRequestBody().setBody("");
        }
        msg.getRequestHeader().setContentLength(msg.getRequestBody().length());
    }

    public static boolean statusMatches(HttpMessage msg, int[] statuses) {
        if (statuses == null || statuses.length == 0) {
            return true;
        }
        int actual = Support.status(msg);
        for (int s : statuses) {
            if (s == actual) {
                return true;
            }
        }
        return false;
    }

    /** Shared probe matcher used by the data-driven rule engine and fixture tests. */
    public static boolean matchesProbe(RuleDefinitions.Probe probe, HttpMessage msg) {
        if (probe == null || msg == null) {
            return false;
        }
        if (!statusMatches(msg, probe.statuses())) {
            return false;
        }
        // Check the cheap header filters first. Body patterns can be expensive.
        String headers = Support.headersAndStatus(msg);
        if (probe.headerRegex() != null && !probe.headerRegex().matcher(headers).find()) {
            return false;
        }
        if (probe.headerNotRegex() != null && probe.headerNotRegex().matcher(headers).find()) {
            return false;
        }
        String body = Support.body(msg);
        if (probe.bodyRegex() != null && !probe.bodyRegex().matcher(body).find()) {
            return false;
        }
        return probe.bodyNotRegex() == null || !probe.bodyNotRegex().matcher(body).find();
    }

    public static String matched(Pattern pattern, String text) {
        if (pattern == null || text == null) {
            return null;
        }
        Matcher m = pattern.matcher(text);
        // A lookahead pattern matches an empty text. That is not evidence.
        return m.find() && !m.group().isEmpty() ? m.group() : null;
    }

    public static String evidenceFor(HttpMessage msg, String probeEvidenceRegex, String fallback) {
        String text = Support.fullResponse(msg);
        if (probeEvidenceRegex != null && !probeEvidenceRegex.isBlank()) {
            Matcher m = Pattern.compile(probeEvidenceRegex, Pattern.DOTALL).matcher(text);
            if (m.find()) {
                String g = m.groupCount() > 0 ? m.group(1) : m.group();
                return Redaction.truncate(Redaction.redact(g), 240);
            }
        }
        return Redaction.truncate(Redaction.redact(fallback), 240);
    }

    public static String requestTarget(HttpMessage msg) {
        try {
            return msg.getRequestHeader().getMethod() + " " + msg.getRequestHeader().getURI();
        } catch (Exception e) {
            return msg.getRequestHeader().getMethod();
        }
    }
}
