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

import com.crimsonwall.crimsonrules.config.CrimsonRulesConfig;
import com.crimsonwall.crimsonrules.support.Thresholds;
import com.crimsonwall.crimsonrules.support.Php2ShellSupport;
import com.crimsonwall.crimsonrules.support.Support;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.AbstractHostPlugin;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;

/** Active scan rule for PHP2Shell (CVE-2026-109618 / CVE-2026-109619). */
public class Php2ShellScanRule extends AbstractHostPlugin {

    private static final Logger LOGGER = LogManager.getLogger(Php2ShellScanRule.class);
    private static final String PREFIX = "crimsonrules.php2shell.";
    private static final int PLUGIN_ID = 60512;

    private final Set<String> reported = ConcurrentHashMap.newKeySet();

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
        return 416;
    }

    @Override
    public int getWascId() {
        return 20;
    }

    @Override
    public Map<String, String> getAlertTags() {
        return Map.of("CVE-2026-109618", "", "CVE-2026-109619", "");
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setAlertRef(PLUGIN_ID + "/session-probe")
                        .setName(Constant.messages.getString(PREFIX + "probe.name"))
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setEvidence("Session ID is too long or contains illegal characters")
                        .build());
    }

    @Override
    public void scan() {
        if (!CrimsonRulesConfig.ALLOW_UPLOAD_PROBES.get()) {
            return;
        }
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        probeSessionUpload(base);
    }

    private void probeSessionUpload(HttpMessage base) {
        String host = base.getRequestHeader().getHostName();
        if (!reported.add(host + "|session-probe")) {
            return;
        }
        HttpMessage attack = getNewMsg();
        try {
            attack.getRequestHeader().setMethod(HttpRequestHeader.POST);
            attack.getRequestHeader().getURI().setPath("/");
            attack.getRequestHeader().getURI().setEscapedQuery("");
        } catch (Exception e) {
            LOGGER.debug("Could not build PHP2Shell probe URI: {}", e.getMessage());
            return;
        }
        String boundary = Support.randomString(24);
        String body = Php2ShellSupport.multipartBody(boundary);
        attack.getRequestHeader().setHeader("Cookie", Php2ShellSupport.INVALID_SESSION_COOKIE);
        attack.getRequestHeader()
                .setHeader(
                        HttpHeader.CONTENT_TYPE,
                        "multipart/form-data; boundary=" + boundary);
        attack.getRequestHeader().setHeader("Accept-Encoding", "identity");
        attack.getRequestBody().setBody(body);
        attack.getRequestHeader().setContentLength(attack.getRequestBody().length());
        try {
            sendAndReceive(attack);
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(
                    "PHP2Shell probe failed for {}: {}",
                    attack.getRequestHeader().getURI(),
                    e.getMessage());
            return;
        }
        if (Php2ShellSupport.hasSessionProbeSignature(Support.body(attack))) {
            Thresholds.raise(
                    newAlert()
                            .setAlertRef(PLUGIN_ID + "/session-probe")
                            .setName(Constant.messages.getString(PREFIX + "probe.name"))
                            .setConfidence(Alert.CONFIDENCE_HIGH)
                            .setAttack(
                                    "POST / with "
                                            + Php2ShellSupport.INVALID_SESSION_COOKIE
                                            + " and "
                                            + Php2ShellSupport.UPLOAD_PROGRESS_FIELD)
                            .setEvidence(
                                    Support.snippetAround(
                                            Support.body(attack), "Failed to write session data", 100))
                            .setOtherInfo(Constant.messages.getString(PREFIX + "probe.otherinfo"))
                            .setMessage(attack),
                    getAlertThreshold());
        }
    }
}
