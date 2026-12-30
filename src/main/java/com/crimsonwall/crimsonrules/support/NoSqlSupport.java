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

import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import org.json.JSONArray;
import org.json.JSONObject;

/** JSON/form/query NoSQL operator-injection helpers. */
public final class NoSqlSupport {

    public enum Operator {
        NE("$ne", "1"),
        GT("$gt", ""),
        REGEX("$regex", ".*");

        private final String mongoName;
        private final String value;

        Operator(String mongoName, String value) {
            this.mongoName = mongoName;
            this.value = value;
        }

        public String mongoName() {
            return mongoName;
        }

        public String value() {
            return value;
        }
    }

    public record JsonLeaf(List<Object> path, Object value) {}

    public record JsonMutation(String controlJson, String attackJson, String payload) {}

    public record PairMutation(String controlParams, String attackParams, String controlPayload) {}

    private static final List<Pattern> ERROR_PATTERNS =
            List.of(
                    Pattern.compile("Mongo(Error|ServerError|DB)", Pattern.CASE_INSENSITIVE),
                    Pattern.compile("E11000 duplicate key", Pattern.CASE_INSENSITIVE),
                    Pattern.compile("\\bBSON\\b|BSONTypeError|org\\.bson|com\\.mongodb", Pattern.CASE_INSENSITIVE),
                    Pattern.compile("CastError|ObjectID", Pattern.CASE_INSENSITIVE),
                    Pattern.compile("CouchDB|NoSQL", Pattern.CASE_INSENSITIVE),
                    Pattern.compile("unknown (top level )?operator|operator not allowed", Pattern.CASE_INSENSITIVE),
                    Pattern.compile("Can't use \\$|Unsupported projection option", Pattern.CASE_INSENSITIVE),
                    Pattern.compile("SyntaxError: Unexpected token", Pattern.CASE_INSENSITIVE));

    private static final List<String> FAILURE_INDICATORS =
            List.of(
                    "invalid",
                    "exception",
                    "access denied",
                    "forbidden",
                    "unauthorized",
                    "not allowed",
                    "login failed",
                    "authentication failed",
                    "bad request",
                    "internal server error");

    private NoSqlSupport() {}

    public static List<Operator> operatorsForStrength(int strengthOrdinal) {
        List<Operator> out = new ArrayList<>();
        out.add(Operator.NE);
        if (strengthOrdinal >= 1) {
            out.add(Operator.GT);
        }
        if (strengthOrdinal >= 2) {
            out.add(Operator.REGEX);
        }
        return out;
    }

    public static Object parseJson(String body) {
        if (body == null) {
            return null;
        }
        String trimmed = body.trim();
        try {
            if (trimmed.startsWith("{")) {
                return new JSONObject(trimmed);
            }
            if (trimmed.startsWith("[")) {
                return new JSONArray(trimmed);
            }
        } catch (Exception e) {
            return null;
        }
        return null;
    }

    public static List<JsonLeaf> collectLeaves(Object root, int maxLeaves) {
        List<JsonLeaf> leaves = new ArrayList<>();
        collectLeaves(root, new ArrayList<>(), leaves, maxLeaves);
        return leaves;
    }

    private static void collectLeaves(
            Object node, List<Object> path, List<JsonLeaf> out, int maxLeaves) {
        if (out.size() >= maxLeaves || node == null) {
            return;
        }
        if (node instanceof JSONObject obj) {
            Iterator<String> keys = obj.keys();
            while (keys.hasNext() && out.size() < maxLeaves) {
                String key = keys.next();
                Object value = obj.opt(key);
                List<Object> child = new ArrayList<>(path);
                child.add(key);
                if (isContainer(value)) {
                    collectLeaves(value, child, out, maxLeaves);
                } else {
                    out.add(new JsonLeaf(List.copyOf(child), value));
                }
            }
        } else if (node instanceof JSONArray arr) {
            for (int i = 0; i < arr.length() && out.size() < maxLeaves; i++) {
                Object value = arr.opt(i);
                List<Object> child = new ArrayList<>(path);
                child.add(i);
                if (isContainer(value)) {
                    collectLeaves(value, child, out, maxLeaves);
                } else {
                    out.add(new JsonLeaf(List.copyOf(child), value));
                }
            }
        }
    }

    private static boolean isContainer(Object value) {
        return value instanceof JSONObject || value instanceof JSONArray;
    }

    public static JsonMutation mutateJson(
            Object root, JsonLeaf leaf, Operator operator, Object controlValue) {
        Object control = mutate(root, leaf.path(), 0, controlValue);
        JSONObject op = new JSONObject();
        op.put(operator.mongoName(), operator == Operator.NE ? JSONObject.NULL : operator.value());
        Object attack = mutate(root, leaf.path(), 0, op);
        String payload = op.toString();
        return new JsonMutation(control.toString(), attack.toString(), payload);
    }

    public static JsonMutation mutateJsonTiming(
            Object root, JsonLeaf leaf, int sleepSeconds, Object controlValue) {
        Object control = mutate(root, leaf.path(), 0, controlValue);
        JSONObject op = new JSONObject();
        op.put("$where", "sleep(" + (sleepSeconds * 1000L) + ")||true");
        Object attack = mutate(root, leaf.path(), 0, op);
        return new JsonMutation(control.toString(), attack.toString(), op.toString());
    }

    private static Object mutate(Object node, List<Object> path, int depth, Object newValue) {
        if (depth == path.size()) {
            return newValue;
        }
        Object token = path.get(depth);
        if (node instanceof JSONObject obj && token instanceof String key) {
            JSONObject copy = new JSONObject();
            for (String k : obj.keySet()) {
                Object value = obj.opt(k);
                if (k.equals(key)) {
                    copy.put(k, mutate(value, path, depth + 1, newValue));
                } else {
                    copy.put(k, value);
                }
            }
            return copy;
        }
        if (node instanceof JSONArray arr && token instanceof Integer index) {
            JSONArray copy = new JSONArray();
            for (int i = 0; i < arr.length(); i++) {
                Object value = arr.opt(i);
                if (i == index) {
                    copy.put(mutate(value, path, depth + 1, newValue));
                } else {
                    copy.put(value);
                }
            }
            return copy;
        }
        return newValue;
    }

    public static String detectError(String baselineBody, String attackBody) {
        if (attackBody == null || attackBody.isEmpty()) {
            return null;
        }
        String baseline = baselineBody == null ? "" : baselineBody;
        for (Pattern pattern : ERROR_PATTERNS) {
            if (pattern.matcher(baseline).find()) {
                continue;
            }
            if (pattern.matcher(attackBody).find()) {
                return pattern.pattern();
            }
        }
        return null;
    }

    public static boolean isTimingConfirmed(long attackMs, long controlMs, int sleepSeconds) {
        return BlindCodeInjectionSupport.looksDelayed(attackMs, controlMs, sleepSeconds);
    }

    /**
     * Conservative differential check: both responses are non-error, they differ significantly,
     * and the attack response does not look like a validation/auth failure that merely echoes the
     * injected operator object.
     */
    public static boolean isDifferential(
            int controlStatus,
            String controlBody,
            int attackStatus,
            String attackBody,
            String payload) {
        if (attackStatus < 200 || attackStatus >= 400) {
            return false;
        }
        if (controlStatus < 200 || controlStatus >= 400) {
            return false;
        }
        if (attackBody == null) {
            attackBody = "";
        }
        if (containsFailureIndicator(attackBody) && !containsFailureIndicator(controlBody)) {
            return false;
        }
        if (payload != null && !payload.isEmpty() && attackBody.contains(payload)) {
            return false;
        }
        if (controlStatus != attackStatus) {
            return true;
        }
        int controlLength = controlBody == null ? 0 : controlBody.length();
        int attackLength = attackBody.length();
        int max = Math.max(1, Math.max(controlLength, attackLength));
        double lengthDelta = Math.abs(attackLength - controlLength) / (double) max;
        if (lengthDelta >= 0.30) {
            return true;
        }
        return similarity(controlBody == null ? "" : controlBody, attackBody) < 0.90;
    }

    private static boolean containsFailureIndicator(String body) {
        if (body == null) {
            return false;
        }
        String lower = body.toLowerCase(Locale.ROOT);
        for (String indicator : FAILURE_INDICATORS) {
            if (lower.contains(indicator)) {
                return true;
            }
        }
        return false;
    }

    private static double similarity(String a, String b) {
        String left = normalize(a);
        String right = normalize(b);
        if (left.equals(right)) {
            return 1.0;
        }
        if (left.isEmpty() || right.isEmpty()) {
            return 0.0;
        }
        int distance = levenshtein(left, right, 400);
        return 1.0 - distance / (double) Math.max(left.length(), right.length());
    }

    private static String normalize(String value) {
        String compact = Support.compact(value);
        return compact.length() <= 400 ? compact : compact.substring(0, 400);
    }

    private static int levenshtein(String a, String b, int cap) {
        int[] previous = new int[b.length() + 1];
        int[] current = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) {
            previous[j] = j;
        }
        for (int i = 1; i <= a.length(); i++) {
            current[0] = i;
            for (int j = 1; j <= b.length(); j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                current[j] =
                        Math.min(
                                Math.min(current[j - 1] + 1, previous[j] + 1),
                                previous[j - 1] + cost);
            }
            int[] tmp = previous;
            previous = current;
            current = tmp;
        }
        return previous[b.length()];
    }

    public static int countParams(String rawParams) {
        if (rawParams == null || rawParams.isEmpty()) {
            return 0;
        }
        return rawParams.split("&", -1).length;
    }

    public static String paramName(String rawParams, int index) {
        if (rawParams == null || rawParams.isEmpty()) {
            return "";
        }
        String[] parts = rawParams.split("&", -1);
        if (index < 0 || index >= parts.length) {
            return "";
        }
        String key = parts[index];
        int eq = key.indexOf('=');
        if (eq >= 0) {
            key = key.substring(0, eq);
        }
        try {
            return URLDecoder.decode(key, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return key;
        }
    }

    public static PairMutation bracketMutation(String rawParams, int index, Operator operator) {
        String[] parts = rawParams.split("&", -1);
        if (index < 0 || index >= parts.length) {
            return null;
        }
        String controlValue = Support.randomString(8);
        String control = replacePart(parts, index, bracketKey(parts[index], "zzz"), controlValue);
        String attack =
                replacePart(
                        parts,
                        index,
                        bracketKey(parts[index], operator.mongoName()),
                        operator.value());
        return new PairMutation(control, attack, controlValue);
    }

    private static String bracketKey(String part, String operator) {
        String key = part;
        int eq = key.indexOf('=');
        if (eq >= 0) {
            key = key.substring(0, eq);
        }
        String decoded;
        try {
            decoded = URLDecoder.decode(key, StandardCharsets.UTF_8);
        } catch (Exception e) {
            decoded = key;
        }
        return URLEncoder.encode(decoded + "[" + operator + "]", StandardCharsets.UTF_8);
    }

    private static String replacePart(String[] parts, int index, String key, String value) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) {
                out.append('&');
            }
            if (i == index) {
                out.append(key).append('=').append(URLEncoder.encode(value, StandardCharsets.UTF_8));
            } else {
                out.append(parts[i]);
            }
        }
        return out.toString();
    }
}
