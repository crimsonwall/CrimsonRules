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
import com.crimsonwall.crimsonrules.support.OastSupport;
import com.crimsonwall.crimsonrules.support.Support;
import com.crimsonwall.crimsonrules.support.BlindCodeInjectionSupport;
import com.crimsonwall.crimsonrules.support.BlindCodeInjectionSupport.OobPayload;
import com.crimsonwall.crimsonrules.support.BlindCodeInjectionSupport.Payload;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import org.apache.commons.configuration.ConversionException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.AbstractAppParamPlugin;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.ruleconfig.RuleConfigParam;

/**
 * Time-based blind code injection checks for language/runtime APIs that are not covered by ZAP's
 * shell-metacharacter timing rule: PHP system(), Perl open() pipe, Ruby open() pipe and Java EL
 * ProcessBuilder/Thread.sleep.
 */
public class BlindCodeInjectionScanRule extends AbstractAppParamPlugin {

    private static final Logger LOGGER = LogManager.getLogger(BlindCodeInjectionScanRule.class);
    private static final String PREFIX = "crimsonrules.blindcode.";
    private static final int PLUGIN_ID = 60504;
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
        return Alert.RISK_HIGH;
    }

    @Override
    public int getCweId() {
        return 94;
    }

    @Override
    public int getWascId() {
        return 20;
    }

    @Override
    public Map<String, String> getAlertTags() {
        return Map.of("OWASP_2025_A05", "", "TEST_TIMING", "");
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

    int getSleepSeconds() {
        return sleepSeconds;
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setConfidence(Alert.CONFIDENCE_MEDIUM)
                        .setParam("q")
                        .setAttack("';system('sleep 5');//")
                        .setEvidence("Response delayed by 5.1s")
                        .build());
    }

    @Override
    public void scan(HttpMessage msg, String param, String value) {
        String path = "";
        try {
            path = getBaseMsg().getRequestHeader().getURI().getPath();
        } catch (Exception ignored) {
            // Unknown path means all language payloads are attempted.
        }
        int confirmations = Support.level(getAttackStrength()) >= 2 ? 2 : 1;
        List<Payload> payloads = BlindCodeInjectionSupport.payloadsFor(path);
        if (Support.level(getAttackStrength()) == 0) {
            // LOW: only one payload per language.
            payloads = limitPerLanguage(payloads, 1);
        }
        for (Payload payload : payloads) {
            if (isStop()) {
                return;
            }
            if (testPayload(param, payload, confirmations)) {
                return;
            }
        }
        if (OastSupport.available() && Support.level(getAttackStrength()) >= 1) {
            for (OobPayload payload : BlindCodeInjectionSupport.oobPayloadsFor(path)) {
                if (isStop()) {
                    return;
                }
                testOobPayload(param, payload);
            }
        }
    }

    /**
     * Registers an out-of-band (OOB) alert for one payload and sends it with the callback host.
     *
     * <p>If no OOB service is available, this skips the payload. It never raises the alert
     * itself: ZAP raises it later, on its own, if the target fetches the callback host.
     */
    private void testOobPayload(String param, OobPayload payload) {
        HttpMessage probe = getNewMsg();
        String host =
                OastSupport.newCallbackHost(
                        newAlert()
                                .setAlertRef(PLUGIN_ID + "/oob/" + payload.language())
                                .setName(
                                        Constant.messages.getString(
                                                PREFIX + "alert.name", payload.language()))
                                .setConfidence(Alert.CONFIDENCE_HIGH)
                                .setParam(param)
                                .setAttack(payload.template())
                                .setEvidence(Constant.messages.getString(PREFIX + "oob.evidence"))
                                .setOtherInfo(
                                        Constant.messages.getString(PREFIX + "oob.otherinfo"))
                                .setMessage(probe));
        if (host == null) {
            // No OOB service available, or registration failed. Try the next payload.
            return;
        }
        sendAndMeasure(param, payload.render(host));
    }

    private static List<Payload> limitPerLanguage(List<Payload> payloads, int maxPerLanguage) {
        java.util.ArrayList<Payload> out = new java.util.ArrayList<>();
        java.util.Map<String, Integer> counts = new java.util.HashMap<>();
        for (Payload payload : payloads) {
            int count = counts.getOrDefault(payload.language(), 0);
            if (count < maxPerLanguage) {
                counts.put(payload.language(), count + 1);
                out.add(payload);
            }
        }
        return out;
    }

    private boolean testPayload(String param, Payload payload, int confirmations) {
        String attackPayload = payload.render(sleepSeconds);
        String controlPayload = payload.render(0);
        TimedResponse attack = sendAndMeasure(param, attackPayload);
        if (attack.millis < 0) {
            return false;
        }
        if (attack.millis < sleepSeconds * 1000L - 1000L) {
            return false;
        }
        TimedResponse control = sendAndMeasure(param, controlPayload);
        if (control.millis < 0
                || !BlindCodeInjectionSupport.looksDelayed(
                        attack.millis, control.millis, sleepSeconds)) {
            return false;
        }
        TimedResponse lastAttack = attack;
        for (int i = 0; i < confirmations; i++) {
            if (isStop()) {
                return false;
            }
            TimedResponse confirmationAttack = sendAndMeasure(param, attackPayload);
            TimedResponse confirmationControl = sendAndMeasure(param, controlPayload);
            if (confirmationAttack.millis < 0
                    || confirmationControl.millis < 0
                    || !BlindCodeInjectionSupport.looksDelayed(
                            confirmationAttack.millis,
                            confirmationControl.millis,
                            sleepSeconds)) {
                return false;
            }
            lastAttack = confirmationAttack;
            control = confirmationControl;
        }
        if (lastAttack.message != null) {
            Thresholds.raise(
                    newAlert()
                            .setAlertRef(PLUGIN_ID + "/" + payload.language())
                            .setName(Constant.messages.getString(PREFIX + "alert.name", payload.language()))
                            .setConfidence(Alert.CONFIDENCE_MEDIUM)
                            .setParam(param)
                            .setAttack(attackPayload)
                            .setEvidence(
                                    Constant.messages.getString(
                                            PREFIX + "evidence",
                                            lastAttack.millis,
                                            control.millis))
                            .setOtherInfo(Constant.messages.getString(PREFIX + "otherinfo"))
                            .setMessage(lastAttack.message),
                    getAlertThreshold());
        }
        return true;
    }

    private record TimedResponse(HttpMessage message, long millis) {}

    private TimedResponse sendAndMeasure(String param, String payload) {
        HttpMessage attack = getNewMsg();
        try {
            setParameter(attack, param, payload);
            long start = System.nanoTime();
            sendAndReceive(attack);
            long elapsed = (System.nanoTime() - start) / 1_000_000L;
            return new TimedResponse(attack, elapsed);
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(
                    "Blind code probe failed for {} [{}]: {}",
                    attack.getRequestHeader().getURI(),
                    param,
                    e.getMessage());
            return new TimedResponse(null, -1);
        }
    }
}
