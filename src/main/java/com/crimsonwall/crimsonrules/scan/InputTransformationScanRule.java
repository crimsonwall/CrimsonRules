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
import com.crimsonwall.crimsonrules.support.Support;
import com.crimsonwall.crimsonrules.support.TransformationSupport;
import com.crimsonwall.crimsonrules.support.TransformationSupport.Check;
import com.crimsonwall.crimsonrules.support.TransformationSupport.Probe;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.AbstractAppParamPlugin;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Detects server-side input transformations (quote consumption, arithmetic/template evaluation
 * and Unicode/encoding normalisation) that can indicate code injection or filter bypasses.
 */
public class InputTransformationScanRule extends AbstractAppParamPlugin {

    private static final Logger LOGGER = LogManager.getLogger(InputTransformationScanRule.class);
    private static final String PREFIX = "crimsonrules.transform.";
    private static final int PLUGIN_ID = 60503;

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
        return 20;
    }

    @Override
    public int getWascId() {
        return 20;
    }

    @Override
    public Map<String, String> getAlertTags() {
        return Map.of("OWASP_2025_A05", "");
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setConfidence(Alert.CONFIDENCE_MEDIUM)
                        .setName(Constant.messages.getString(PREFIX + "alert.name", "arithmetic evaluation"))
                        .setParam("q")
                        .setAttack("1234*5678")
                        .setEvidence("7006652")
                        .build());
    }

    @Override
    public void scan(HttpMessage msg, String param, String value) {
        String baselineBody = Support.body(getBaseMsg());
        List<Check> checks = TransformationSupport.checksForStrength(Support.level(getAttackStrength()));
        for (Check check : checks) {
            if (isStop()) {
                return;
            }
            if (testCheck(param, baselineBody, check)) {
                return;
            }
        }
    }

    private boolean testCheck(String param, String baselineBody, Check check) {
        for (int attempt = 0; attempt < 2; attempt++) {
            Probe probe = check.builder().apply("");
            HttpMessage attack = getNewMsg();
            try {
                setParameter(attack, param, new String(probe.payload(), StandardCharsets.UTF_8));
                sendAndReceive(attack);
            } catch (IOException | RuntimeException e) {
                LOGGER.debug(
                        "Transformation probe {} failed for {} [{}]: {}",
                        check.id(),
                        attack.getRequestHeader().getURI(),
                        param,
                        e.getMessage());
                return false;
            }
            String attackBody = Support.body(attack);
            String expected = matchedExpected(baselineBody, attackBody, probe);
            if (expected == null) {
                return false;
            }
            if (attempt == 1) {
                String evidence = Support.snippetAround(attackBody, expected, 80);
                Thresholds.raise(
                        newAlert()
                                .setAlertRef(PLUGIN_ID + "/" + check.id())
                                .setName(Constant.messages.getString(PREFIX + "alert.name", check.name()))
                                .setConfidence(Alert.CONFIDENCE_MEDIUM)
                                .setParam(param)
                                .setAttack(new String(probe.payload(), StandardCharsets.UTF_8))
                                .setEvidence(evidence)
                                .setOtherInfo(Constant.messages.getString(PREFIX + "otherinfo"))
                                .setMessage(attack),
                        getAlertThreshold());
                return true;
            }
        }
        return false;
    }

    private static String matchedExpected(String baselineBody, String attackBody, Probe probe) {
        if (baselineBody == null || attackBody == null || probe == null) {
            return null;
        }
        // Reuse the support check for consistency, then return the concrete matched value.
        if (!TransformationSupport.isTransformation(
                baselineBody, attackBody, probe.payload(), probe)) {
            return null;
        }
        String wire = new String(probe.payload(), StandardCharsets.ISO_8859_1);
        for (String expected : probe.expected()) {
            if (!expected.isEmpty()
                    && !baselineBody.contains(expected)
                    && !wire.contains(expected)
                    && attackBody.contains(expected)) {
                return expected;
            }
        }
        return null;
    }
}
