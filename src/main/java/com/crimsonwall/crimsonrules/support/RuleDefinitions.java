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

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.json.JSONArray;
import org.json.JSONObject;

/** Loads data-driven active rule definitions from probes.json. */
public final class RuleDefinitions {

    public record Probe(
            String ref,
            String name,
            String path,
            String query,
            String method,
            String body,
            String contentType,
            Map<String, String> headers,
            boolean escapedPath,
            boolean relative,
            boolean stripAuth,
            boolean followRedirects,
            int minStrength,
            String optIn,
            int[] statuses,
            Pattern bodyRegex,
            Pattern bodyNotRegex,
            Pattern headerRegex,
            Pattern headerNotRegex,
            String evidenceRegex,
            String otherInfo,
            int risk,
            int confidence,
            String controlPath,
            String controlQuery) {}

    public record RuleDef(
            String key,
            int risk,
            int confidence,
            int cwe,
            int wasc,
            int category,
            List<String> tags,
            List<Probe> probes) {}

    public static final int SCHEMA_VERSION = 1;
    private static final Logger LOGGER = LogManager.getLogger(RuleDefinitions.class);
    private static volatile int schemaVersion;
    private static final Map<String, RuleDef> RULES = new LinkedHashMap<>();
    private static final Map<Integer, RuleDef> BY_ID = new LinkedHashMap<>();

    static {
        load();
    }

    private RuleDefinitions() {}

    public static RuleDef get(String key) {
        return RULES.get(key);
    }

    public static RuleDef byId(int id) {
        return BY_ID.get(id);
    }

    public static int schemaVersion() {
        return schemaVersion;
    }

    public static int size() {
        return RULES.size();
    }

    public static Map<String, RuleDef> all() {
        return Collections.unmodifiableMap(RULES);
    }

    private static void load() {
        Map<String, RuleDef> out = RULES;
        try (InputStream in =
                RuleDefinitions.class.getResourceAsStream(
                        "/com/crimsonwall/crimsonrules/resources/probes.json")) {
            if (in == null) {
                LOGGER.warn("Crimson Rules probes.json is missing; data-driven rules disabled");
                return;
            }
            String json = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            JSONObject root = new JSONObject(json);
            schemaVersion = root.optInt("schemaVersion", 0);
            if (schemaVersion != SCHEMA_VERSION) {
                LOGGER.warn(
                        "Crimson Rules probes.json schemaVersion={} (expected {})",
                        schemaVersion,
                        SCHEMA_VERSION);
            }
            for (String id : root.keySet()) {
                if (!id.matches("\\d+")) {
                    continue;
                }
                JSONObject obj = root.optJSONObject(id);
                if (obj == null) {
                    LOGGER.warn("Crimson Rules probes.json rule {} is not an object; skipped", id);
                    continue;
                }
                String key = obj.optString("key", "");
                if (key.isBlank()) {
                    LOGGER.warn("Crimson Rules probes.json rule {} has no key; skipped", id);
                    continue;
                }
                int risk = RuleSupport.risk(obj.optString("risk", "medium"));
                int confidence = RuleSupport.confidence(obj.optString("confidence", "medium"));
                int cwe = obj.optInt("cwe", 200);
                int wasc = obj.optInt("wasc", 13);
                int category = RuleSupport.category(obj.optString("category", "misc"));
                List<String> tags = new ArrayList<>();
                JSONArray tagArr = obj.optJSONArray("tags");
                if (tagArr != null) {
                    for (int i = 0; i < tagArr.length(); i++) {
                        tags.add(tagArr.optString(i, ""));
                    }
                }
                List<Probe> probes = new ArrayList<>();
                JSONArray probeArr = obj.optJSONArray("probes");
                if (probeArr == null || probeArr.isEmpty()) {
                    LOGGER.warn("Crimson Rules probes.json rule {} has no probes", id);
                }
                if (probeArr != null) {
                    for (int i = 0; i < probeArr.length(); i++) {
                        JSONObject p = probeArr.optJSONObject(i);
                        if (p == null) {
                            continue;
                        }
                        Map<String, String> headers = new LinkedHashMap<>();
                        JSONObject h = p.optJSONObject("headers");
                        if (h != null) {
                            for (String hk : h.keySet()) {
                                headers.put(hk, h.optString(hk, ""));
                            }
                        }
                        int[] statuses = null;
                        JSONArray st = p.optJSONArray("status");
                        if (st != null) {
                            statuses = new int[st.length()];
                            for (int j = 0; j < st.length(); j++) {
                                statuses[j] = st.optInt(j);
                            }
                        }
                        String probeRisk = p.optString("risk", "");
                        String probeConfidence = p.optString("confidence", "");
                        if (p.optString("path", "").isBlank()
                                && p.optString("method", "GET").isBlank()) {
                            LOGGER.warn("Crimson Rules probes.json {} probe {} has no path", id, i);
                        }
                        probes.add(
                                new Probe(
                                        p.optString("ref", ""),
                                        p.optString("name", ""),
                                        p.optString("path", "/"),
                                        p.optString("query", ""),
                                        p.optString("method", "GET"),
                                        p.has("body") ? p.optString("body", "") : null,
                                        p.has("contentType")
                                                ? p.optString("contentType", "")
                                                : null,
                                        Collections.unmodifiableMap(headers),
                                        p.optBoolean("escapedPath", false),
                                        p.optBoolean("relative", false),
                                        p.optBoolean("stripAuth", true),
                                        p.optBoolean("followRedirects", false),
                                        p.optInt("minStrength", 0),
                                        p.optString("optIn", ""),
                                        statuses,
                                        pattern(p.optString("bodyRegex", "")),
                                        pattern(p.optString("bodyNotRegex", "")),
                                        pattern(p.optString("headerRegex", "")),
                                        pattern(p.optString("headerNotRegex", "")),
                                        p.optString("evidenceRegex", ""),
                                        p.optString("otherInfo", ""),
                                        probeRisk.isBlank() ? risk : RuleSupport.risk(probeRisk),
                                        probeConfidence.isBlank()
                                                ? confidence
                                                : RuleSupport.confidence(probeConfidence),
                                        // Null means the default control of the engine.
                                        p.has("controlPath") ? p.getString("controlPath") : null,
                                        p.has("controlQuery")
                                                ? p.getString("controlQuery")
                                                : null));
                    }
                }
                RuleDef def = new RuleDef(
                        key,
                        risk,
                        confidence,
                        cwe,
                        wasc,
                        category,
                        Collections.unmodifiableList(tags),
                        Collections.unmodifiableList(probes));
                out.put(key, def);
                try {
                    BY_ID.put(Integer.parseInt(id), def);
                } catch (NumberFormatException ignored) {
                }
            }
        } catch (Exception e) {
            LOGGER.error(
                    "Crimson Rules failed to load probes.json; data-driven rules disabled: {}",
                    e.getMessage());
        }
    }

    private static Pattern pattern(String raw) {
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        try {
            return Pattern.compile(raw, Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
        } catch (Exception e) {
            LOGGER.warn("Crimson Rules probes.json has invalid regex [{}]: {}", raw, e.getMessage());
            return null;
        }
    }
}
