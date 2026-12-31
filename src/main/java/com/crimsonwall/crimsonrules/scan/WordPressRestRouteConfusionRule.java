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
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Support;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** 60520 - non-destructive WordPress wp2shell (CVE-2026-63030) version/route check. */
public class WordPressRestRouteConfusionRule extends AbstractKeyedHostRule {

    private static final Pattern VERSION =
            Pattern.compile("wordpress\\.org/\\?v=([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)", Pattern.CASE_INSENSITIVE);

    public WordPressRestRouteConfusionRule() {
        super(
                60520,
                "wordpresswp2shell",
                Alert.RISK_MEDIUM,
                Alert.CONFIDENCE_MEDIUM,
                20,
                20,
                Category.INJECTION,
                "OWASP_2025_A06");
    }

    @Override
    public void scan() {
        HttpMessage rest = get("/wp-json/");
        if (rest == null || Support.status(rest) != 200 || !Support.body(rest).contains("\"namespaces\"")) {
            return;
        }
        HttpMessage feed = get("/feed/");
        String version = null;
        if (feed != null) {
            Matcher m = VERSION.matcher(Support.body(feed));
            if (m.find()) {
                version = m.group(1);
            }
        }
        if (version == null || !affected(version)) {
            return;
        }
        // Non-destructive detector shape: empty batch only. No inner routes, SQLi or writes.
        HttpMessage batch =
                doRequest(
                        "POST",
                        "/wp-json/batch/v1",
                        "",
                        "{\"requests\":[]}",
                        "application/json",
                        null,
                        true,
                        false,
                        false,
                        false);
        if (batch == null) {
            return;
        }
        int st = Support.status(batch);
        String body = Support.body(batch);
        if (st != 200 || !body.contains("\"responses\"")) {
            return;
        }
        Thresholds.raise(
                newAlert()
                        .setAlertRef("60520/route-confusion-candidate")
                        .setName(RuleSupport.msg(messageKey() + "alert.name"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_LOW)
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setAttack("WordPress REST batch empty-request probe accepted with version " + version)
                        .setEvidence("version=" + version + ", POST /wp-json/batch/v1 status=200 responses=[]")
                        .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                        .setMessage(batch),
                getAlertThreshold());
    }

    static boolean affected(String version) {
        String[] p = version.split("\\.");
        if (p.length < 2) {
            return false;
        }
        try {
            int major = Integer.parseInt(p[0]);
            int minor = Integer.parseInt(p[1]);
            int patch = p.length > 2 ? Integer.parseInt(p[2].replaceAll("[^0-9].*", "")) : 0;
            if (major == 6 && minor == 9) {
                return patch >= 0 && patch <= 4;
            }
            if (major == 7 && minor == 0) {
                return patch <= 1;
            }
        } catch (NumberFormatException ignored) {
            return false;
        }
        return false;
    }
}
