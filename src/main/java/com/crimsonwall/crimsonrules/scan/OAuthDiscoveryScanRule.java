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
import com.crimsonwall.crimsonrules.support.OAuthSupport;
import com.crimsonwall.crimsonrules.support.OAuthSupport.Discovery;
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
import org.parosproxy.paros.network.HttpMessage;

/**
 * Discovers OAuth/OIDC discovery metadata endpoints that ZAP's Hidden Files rule does not probe,
 * and highlights interesting endpoints such as dynamic client registration.
 */
public class OAuthDiscoveryScanRule extends AbstractHostPlugin {

    private static final Logger LOGGER = LogManager.getLogger(OAuthDiscoveryScanRule.class);
    private static final String PREFIX = "crimsonrules.oauth.";
    private static final int PLUGIN_ID = 60513;

    private static final List<String> PATHS =
            List.of(
                    "/.well-known/openid-configuration",
                    "/.well-known/oauth-authorization-server");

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
        return Category.INFO_GATHER;
    }

    @Override
    public int getRisk() {
        return Alert.RISK_INFO;
    }

    @Override
    public int getCweId() {
        return 200;
    }

    @Override
    public int getWascId() {
        return 13;
    }

    @Override
    public Map<String, String> getAlertTags() {
        return Map.of("OWASP_2025_A07", "");
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setAttack("/.well-known/openid-configuration")
                        .setEvidence("authorization_endpoint=https://example.com/authorize")
                        .build());
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        String host = base.getRequestHeader().getHostName();
        for (String path : PATHS) {
            if (isStop()) {
                return;
            }
            if (reported.contains(host + "|" + path)) {
                continue;
            }
            HttpMessage probe = getNewMsg();
            try {
                probe.getRequestHeader().setMethod("GET");
                probe.getRequestHeader().getURI().setPath(path);
                probe.getRequestHeader().getURI().setEscapedQuery("");
                probe.getRequestBody().setBody("");
                probe.getRequestHeader().setContentLength(0);
            } catch (Exception e) {
                LOGGER.debug("Could not build OAuth discovery probe: {}", e.getMessage());
                continue;
            }
            try {
                sendAndReceive(probe);
            } catch (IOException | RuntimeException e) {
                LOGGER.debug(
                        "OAuth discovery probe failed for {}: {}",
                        probe.getRequestHeader().getURI(),
                        e.getMessage());
                continue;
            }
            if (Support.status(probe) != 200) {
                continue;
            }
            String body = Support.body(probe);
            String contentType = Support.contentType(probe);
            if (!OAuthSupport.looksLikeOAuthMetadata(contentType, body)) {
                continue;
            }
            Discovery discovery = OAuthSupport.parse(body);
            if (discovery == null) {
                continue;
            }
            reported.add(host + "|" + path);
            Thresholds.raise(
                    newAlert()
                            .setConfidence(Alert.CONFIDENCE_HIGH)
                            .setAttack(path)
                            .setEvidence(Support.truncate(String.join(", ", discovery.endpoints()), 300))
                            .setOtherInfo(
                                    Constant.messages.getString(
                                            PREFIX + "otherinfo",
                                            discovery.issuer(),
                                            discovery.dynamicRegistration(),
                                            discovery.implicitFlow(),
                                            discovery.passwordGrant(),
                                            String.join(", ", discovery.endpoints())))
                            .setMessage(probe),
                    getAlertThreshold());
        }
    }
}
