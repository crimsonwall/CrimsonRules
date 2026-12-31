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
package com.crimsonwall.crimsonrules.scan;

import com.crimsonwall.crimsonrules.support.Thresholds;
import com.crimsonwall.crimsonrules.support.NoSqlSupport;
import com.crimsonwall.crimsonrules.support.NoSqlSupport.JsonLeaf;
import com.crimsonwall.crimsonrules.support.NoSqlSupport.JsonMutation;
import com.crimsonwall.crimsonrules.support.NoSqlSupport.Operator;
import com.crimsonwall.crimsonrules.support.NoSqlSupport.PairMutation;
import com.crimsonwall.crimsonrules.support.Support;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import org.apache.commons.configuration.ConversionException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.AbstractAppPlugin;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.ruleconfig.RuleConfigParam;

/**
 * NoSQL injection active scan rule: JSON operator injection (both error-based and conservative
 * boolean differentials), form/query bracket operator injection, and optional $where timing.
 */
public class NoSqlInjectionScanRule extends AbstractAppPlugin {

    private static final Logger LOGGER = LogManager.getLogger(NoSqlInjectionScanRule.class);
    private static final String PREFIX = "crimsonrules.nosql.";
    private static final int PLUGIN_ID = 60511;
    private static final int DEFAULT_SLEEP_SECONDS = 5;

    private int sleepSeconds = DEFAULT_SLEEP_SECONDS;

    @Override
    public int getId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return Constant.messages.getString(PREFIX + "name");
    }

    @Override
    public String getDescription() {
        return Constant.messages.getString(PREFIX + "desc");
    }

    @Override
    public String getSolution() {
        return Constant.messages.getString(PREFIX + "soln");
    }

    @Override
    public String getReference() {
        return Constant.messages.getString(PREFIX + "refs");
    }

    @Override
    public int getCategory() {
        return Category.INJECTION;
    }

    @Override
    public int getRisk() {
        return Alert.RISK_MEDIUM;
    }

    @Override
    public int getCweId() {
        return 943;
    }

    @Override
    public int getWascId() {
        return 19;
    }

    @Override
    public Map<String, String> getAlertTags() {
        return Map.of("OWASP_2025_A05", "");
    }

    @Override
    public void init() {
        try {
            sleepSeconds =
                    getConfig()
                            .getInt(
                                    RuleConfigParam.RULE_COMMON_SLEEP_TIME,
                                    DEFAULT_SLEEP_SECONDS);
        } catch (ConversionException e) {
            sleepSeconds = DEFAULT_SLEEP_SECONDS;
        }
        if (sleepSeconds < 1) {
            sleepSeconds = 1;
        }
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setConfidence(Alert.CONFIDENCE_MEDIUM)
                        .setName(Constant.messages.getString(PREFIX + "error.name"))
                        .setParam("password")
                        .setAttack("{\"$ne\":null}")
                        .setEvidence("MongoServerError: unknown operator")
                        .build());
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        int strength = Support.level(getAttackStrength());
        if (scanJson(base, strength)) {
            return;
        }
        if (isStop()) {
            return;
        }
        if (scanFormBody(base, strength)) {
            return;
        }
        if (isStop()) {
            return;
        }
        scanQuery(base, strength);
    }

    private boolean scanJson(HttpMessage base, int strength) {
        String body = base.getRequestBody().toString();
        if (body == null || body.isBlank()) {
            return false;
        }
        String trimmed = body.trim();
        String contentType = Support.requestContentType(base);
        boolean looksJson =
                trimmed.startsWith("{")
                        || trimmed.startsWith("[")
                        || contentType.contains("json");
        if (!looksJson) {
            return false;
        }
        Object root = NoSqlSupport.parseJson(body);
        if (root == null) {
            return false;
        }
        int maxLeaves = switch (strength) {
            case 0 -> 3;
            case 1 -> 5;
            case 2 -> 10;
            default -> 16;
        };
        List<JsonLeaf> leaves = NoSqlSupport.collectLeaves(root, maxLeaves);
        List<Operator> operators = NoSqlSupport.operatorsForStrength(strength);
        int timingBudget = strength >= 3 ? 2 : 1;
        for (int leafIndex = 0; leafIndex < leaves.size(); leafIndex++) {
            if (isStop()) {
                return false;
            }
            JsonLeaf leaf = leaves.get(leafIndex);
            Object controlValue = leaf.value() == null ? org.json.JSONObject.NULL : leaf.value();
            List<Operator> ops = operators;
            if (ops.isEmpty()) {
                return false;
            }
            JsonMutation first = NoSqlSupport.mutateJson(root, leaf, ops.get(0), controlValue);
            Exchange control = sendJson(base, first.controlJson());
            if (control == null) {
                continue;
            }
            for (Operator operator : ops) {
                if (isStop()) {
                    return false;
                }
                JsonMutation mutation =
                        NoSqlSupport.mutateJson(root, leaf, operator, controlValue);
                Exchange attack = sendJson(base, mutation.attackJson());
                if (attack == null) {
                    continue;
                }
                String param = pathToString(leaf);
                String error =
                        NoSqlSupport.detectError(control.body, attack.body);
                if (error != null) {
                    raise(
                            PLUGIN_ID + "/error",
                            PREFIX + "error.name",
                            Alert.RISK_HIGH,
                            Alert.CONFIDENCE_MEDIUM,
                            param,
                            mutation.payload(),
                            Support.snippetAround(attack.body, error, 80),
                            Constant.messages.getString(PREFIX + "error.otherinfo", error),
                            attack.message);
                    return true;
                }
                if (NoSqlSupport.isDifferential(
                        control.status,
                        control.body,
                        attack.status,
                        attack.body,
                        mutation.payload())
                        && confirmed(control, attack, mutation.payload())) {
                    raise(
                            PLUGIN_ID + "/operator",
                            PREFIX + "operator.name",
                            Alert.RISK_MEDIUM,
                            Alert.CONFIDENCE_MEDIUM,
                            param,
                            mutation.payload(),
                            Support.snippetAround(attack.body, mutation.payload(), 60),
                            Constant.messages.getString(
                                    PREFIX + "operator.otherinfo", operator.mongoName()),
                            attack.message);
                    return true;
                }
            }
            if (strength >= 2 && leafIndex < timingBudget) {
                if (timingTestJson(base, root, leaf, controlValue, control, strength)) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean timingTestJson(
            HttpMessage base,
            Object root,
            JsonLeaf leaf,
            Object controlValue,
            Exchange initialControl,
            int strength) {
        if (isStop()) {
            return false;
        }
        JsonMutation timing =
                NoSqlSupport.mutateJsonTiming(root, leaf, sleepSeconds, controlValue);
        Exchange attack = sendJson(base, timing.attackJson());
        if (attack == null
                || !NoSqlSupport.isTimingConfirmed(
                        attack.elapsedMs, initialControl.elapsedMs, sleepSeconds)) {
            return false;
        }
        int confirmations = strength >= 3 ? 2 : 1;
        for (int i = 0; i < confirmations; i++) {
            if (isStop()) {
                return false;
            }
            Exchange control = sendJson(base, timing.controlJson());
            attack = sendJson(base, timing.attackJson());
            if (control == null
                    || attack == null
                    || !NoSqlSupport.isTimingConfirmed(
                            attack.elapsedMs, control.elapsedMs, sleepSeconds)) {
                return false;
            }
        }
        raise(
                PLUGIN_ID + "/timing",
                PREFIX + "timing.name",
                Alert.RISK_HIGH,
                Alert.CONFIDENCE_HIGH,
                pathToString(leaf),
                timing.payload(),
                Constant.messages.getString(
                        PREFIX + "timing.evidence", attack.elapsedMs, initialControl.elapsedMs),
                Constant.messages.getString(PREFIX + "timing.otherinfo"),
                attack.message);
        return true;
    }

    private boolean scanFormBody(HttpMessage base, int strength) {
        String contentType = Support.requestContentType(base);
        if (!contentType.contains("application/x-www-form-urlencoded")) {
            return false;
        }
        String body = base.getRequestBody().toString();
        if (body == null || body.isBlank()) {
            return false;
        }
        return scanPairParams(base, body, true, strength);
    }

    private boolean scanQuery(HttpMessage base, int strength) {
        String query;
        try {
            query = base.getRequestHeader().getURI().getEscapedQuery();
        } catch (Exception e) {
            return false;
        }
        if (query == null || query.isBlank()) {
            return false;
        }
        return scanPairParams(base, query, false, strength);
    }

    private boolean scanPairParams(
            HttpMessage base, String rawParams, boolean isBody, int strength) {
        int count = NoSqlSupport.countParams(rawParams);
        int maxParams = Math.min(count, strength >= 2 ? 8 : 4);
        List<Operator> operators = NoSqlSupport.operatorsForStrength(strength);
        if (operators.isEmpty()) {
            return false;
        }
        for (int index = 0; index < maxParams; index++) {
            if (isStop()) {
                return false;
            }
            PairMutation first = NoSqlSupport.bracketMutation(rawParams, index, operators.get(0));
            if (first == null) {
                continue;
            }
            Exchange control = sendPair(base, first.controlParams(), isBody);
            if (control == null) {
                continue;
            }
            String param = NoSqlSupport.paramName(rawParams, index);
            for (Operator operator : operators) {
                if (isStop()) {
                    return false;
                }
                PairMutation mutation = NoSqlSupport.bracketMutation(rawParams, index, operator);
                if (mutation == null) {
                    continue;
                }
                Exchange attack = sendPair(base, mutation.attackParams(), isBody);
                if (attack == null) {
                    continue;
                }
                String error = NoSqlSupport.detectError(control.body, attack.body);
                if (error != null) {
                    raise(
                            PLUGIN_ID + "/error",
                            PREFIX + "error.name",
                            Alert.RISK_HIGH,
                            Alert.CONFIDENCE_MEDIUM,
                            param,
                            "$" + operator.mongoName(),
                            Support.snippetAround(attack.body, error, 80),
                            Constant.messages.getString(PREFIX + "error.otherinfo", error),
                            attack.message);
                    return true;
                }
                if (NoSqlSupport.isDifferential(
                        control.status,
                        control.body,
                        attack.status,
                        attack.body,
                        "$" + operator.mongoName())
                        && confirmed(control, attack, "$" + operator.mongoName())) {
                    raise(
                            PLUGIN_ID + "/operator",
                            PREFIX + "operator.name",
                            Alert.RISK_MEDIUM,
                            Alert.CONFIDENCE_MEDIUM,
                            param,
                            param + "[$" + operator.mongoName() + "]=" + operator.value(),
                            Support.snippetAround(attack.body, "", 60),
                            Constant.messages.getString(
                                    PREFIX + "operator.otherinfo", operator.mongoName()),
                            attack.message);
                    return true;
                }
            }
        }
        return false;
    }

    // One sample can differ by chance. The control must be stable and the attack must repeat.
    private boolean confirmed(Exchange control, Exchange attack, String payload) {
        Exchange control2 = send(control.message.cloneRequest());
        Exchange attack2 = send(attack.message.cloneRequest());
        return control2 != null
                && attack2 != null
                && !NoSqlSupport.isDifferential(
                        control.status, control.body, control2.status, control2.body, payload)
                && NoSqlSupport.isDifferential(
                        control2.status, control2.body, attack2.status, attack2.body, payload);
    }

    private Exchange sendJson(HttpMessage base, String json) {
        HttpMessage msg = getNewMsg();
        msg.getRequestBody().setBody(json);
        msg.getRequestHeader().setContentLength(msg.getRequestBody().length());
        return send(msg);
    }

    private Exchange sendPair(HttpMessage base, String params, boolean isBody) {
        HttpMessage msg = getNewMsg();
        if (isBody) {
            msg.getRequestBody().setBody(params);
            msg.getRequestHeader().setContentLength(msg.getRequestBody().length());
        } else {
            try {
                msg.getRequestHeader().getURI().setEscapedQuery(params);
            } catch (Exception e) {
                return null;
            }
        }
        return send(msg);
    }

    private Exchange send(HttpMessage msg) {
        try {
            long start = System.nanoTime();
            sendAndReceive(msg);
            long elapsed = (System.nanoTime() - start) / 1_000_000L;
            return new Exchange(
                    msg, Support.status(msg), Support.body(msg), elapsed);
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(
                    "NoSQL probe failed for {}: {}",
                    msg.getRequestHeader().getURI(),
                    e.getMessage());
            return null;
        }
    }

    private void raise(
            String alertRef,
            String nameKey,
            int risk,
            int confidence,
            String param,
            String attack,
            String evidence,
            String otherInfo,
            HttpMessage msg) {
        Thresholds.raise(
                newAlert()
                        .setAlertRef(alertRef)
                        .setName(Constant.messages.getString(nameKey))
                        .setRisk(risk)
                        .setConfidence(confidence)
                        .setParam(param)
                        .setAttack(attack)
                        .setEvidence(evidence)
                        .setOtherInfo(otherInfo)
                        .setMessage(msg),
                getAlertThreshold());
    }

    private static String pathToString(JsonLeaf leaf) {
        StringBuilder out = new StringBuilder();
        for (Object token : leaf.path()) {
            if (out.length() > 0) {
                out.append('.');
            }
            out.append(token);
        }
        return out.toString();
    }

    private static final class Exchange {
        final HttpMessage message;
        final int status;
        final String body;
        final long elapsedMs;

        Exchange(HttpMessage message, int status, String body, long elapsedMs) {
            this.message = message;
            this.status = status;
            this.body = body;
            this.elapsedMs = elapsedMs;
        }
    }
}
