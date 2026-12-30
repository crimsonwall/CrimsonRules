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
import java.util.Set;
import java.util.TreeSet;
import org.json.JSONObject;

/** Parses OAuth/OIDC discovery metadata and extracts interesting endpoints. */
public final class OAuthSupport {

    private static final List<String> ENDPOINT_KEYS =
            List.of(
                    "issuer",
                    "authorization_endpoint",
                    "token_endpoint",
                    "jwks_uri",
                    "registration_endpoint",
                    "userinfo_endpoint",
                    "end_session_endpoint",
                    "device_authorization_endpoint",
                    "pushed_authorization_request_endpoint",
                    "revocation_endpoint",
                    "introspection_endpoint");

    public record Discovery(
            String issuer,
            List<String> endpoints,
            boolean dynamicRegistration,
            boolean implicitFlow,
            boolean passwordGrant,
            String raw) {}

    private OAuthSupport() {}

    public static Discovery parse(String body) {
        if (body == null || body.isBlank()) {
            return null;
        }
        JSONObject json;
        try {
            json = new JSONObject(body);
        } catch (Exception e) {
            return null;
        }
        String issuer = json.optString("issuer", "");
        if (issuer.isEmpty() && !json.has("authorization_endpoint")) {
            return null;
        }
        List<String> endpoints = new ArrayList<>();
        for (String key : ENDPOINT_KEYS) {
            String value = json.optString(key, "");
            if (!value.isEmpty()) {
                endpoints.add(key + "=" + value);
            }
        }
        Set<String> responseTypes = stringSet(json, "response_types_supported");
        boolean implicit =
                responseTypes.contains("token")
                        || responseTypes.contains("id_token token")
                        || responseTypes.contains("token id_token");
        Set<String> grantTypes = stringSet(json, "grant_types_supported");
        boolean password = grantTypes.contains("password");
        boolean registration =
                json.has("registration_endpoint")
                        && !json.optString("registration_endpoint", "").isBlank();
        return new Discovery(issuer, endpoints, registration, implicit, password, body);
    }

    private static Set<String> stringSet(JSONObject json, String key) {
        Set<String> out = new TreeSet<>();
        Object value = json.opt(key);
        if (value instanceof org.json.JSONArray array) {
            for (int i = 0; i < array.length(); i++) {
                String s = array.optString(i, "");
                if (!s.isBlank()) {
                    out.add(s.toLowerCase(Locale.ROOT));
                }
            }
        }
        return out;
    }

    public static boolean looksLikeOAuthMetadata(String contentType, String body) {
        if (body == null || body.isBlank()) {
            return false;
        }
        if (contentType != null
                && !contentType.toLowerCase(Locale.ROOT).contains("json")
                && !contentType.toLowerCase(Locale.ROOT).contains("text")) {
            return false;
        }
        return body.contains("authorization_endpoint") || body.contains("token_endpoint");
    }
}
