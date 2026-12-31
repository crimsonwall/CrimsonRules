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
import com.crimsonwall.crimsonrules.support.Seen;
import com.crimsonwall.crimsonrules.support.Support;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.AbstractAppPlugin;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Detects Google API keys in responses. Inspired by ActiveScan++'s GoogleApiKeyScan but without
 * making external verification calls to Google.
 */
public class GoogleApiKeyScanRule extends AbstractAppPlugin {

    private static final String PREFIX = "crimsonrules.googleapi.";
    private static final int PLUGIN_ID = 60510;
    private static final Pattern API_KEY_PATTERN =
            Pattern.compile("AIza[0-9A-Za-z_-]{35}");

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
        return Map.of("OWASP_2025_A01", "");
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setAttack("Google API key in response")
                        .setEvidence("AIza...abcd")
                        .build());
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        String response = Support.fullResponse(base);
        Set<String> keys = new LinkedHashSet<>();
        Matcher matcher = API_KEY_PATTERN.matcher(response);
        while (matcher.find()) {
            keys.add(matcher.group());
        }
        if (keys.isEmpty()) {
            return;
        }
        String host = base.getRequestHeader().getHostName();
        for (String key : keys) {
            if (!Seen.first("GoogleApiKeyScanRule|" + System.identityHashCode(getParent()) + "|" + host + "|" + key)) {
                continue;
            }
            String redacted = redact(key);
            Thresholds.raise(
                    newAlert()
                            .setConfidence(Alert.CONFIDENCE_HIGH)
                            .setAttack("Google API key in response")
                            .setEvidence(redacted)
                            .setOtherInfo(
                                    Constant.messages.getString(PREFIX + "otherinfo", redacted))
                            .setMessage(base),
                    getAlertThreshold());
        }
    }

    static String redact(String key) {
        if (key == null || key.length() <= 8) {
            return "AIza...";
        }
        return key.substring(0, 4) + "..." + key.substring(key.length() - 4);
    }
}
