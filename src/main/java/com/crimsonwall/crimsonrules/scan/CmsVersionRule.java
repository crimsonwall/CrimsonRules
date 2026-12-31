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

/** 60569 - Drupal/Joomla version detection from bundled text/manifest files. */
public class CmsVersionRule extends AbstractKeyedHostRule {

    private static final Pattern DRUPAL = Pattern.compile("(?i)Drupal\\s+([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)");
    private static final Pattern JOOMLA = Pattern.compile("(?is)<version>([^<]+)</version>");

    public CmsVersionRule() {
        super(
                60569,
                "cmsversion",
                Alert.RISK_INFO,
                Alert.CONFIDENCE_HIGH,
                200,
                13,
                Category.INFO_GATHER,
                "OWASP_2025_A06");
    }

    @Override
    public void scan() {
        HttpMessage drupal = get("/CHANGELOG.txt");
        if (drupal != null && Support.status(drupal) == 200) {
            Matcher m = DRUPAL.matcher(Support.body(drupal));
            if (m.find()) {
                raise("60569/drupal-changelog", "Drupal " + m.group(1) + " (CHANGELOG.txt)", drupal, Alert.CONFIDENCE_HIGH);
            }
        }
        if (isStop()) return;
        HttpMessage joomla = get("/administrator/manifests/files/joomla.xml");
        if (joomla != null && Support.status(joomla) == 200) {
            Matcher m = JOOMLA.matcher(Support.body(joomla));
            if (m.find()) {
                raise("60569/joomla-manifest", "Joomla " + m.group(1) + " (joomla.xml)", joomla, Alert.CONFIDENCE_HIGH);
            }
        }
        if (isStop()) return;
        HttpMessage drupalSource = get("/core/lib/Drupal.php");
        if (drupalSource != null && Support.status(drupalSource) == 200) {
            Matcher m = Pattern.compile("const\\s+VERSION\\s*=\\s*'([^']+)'").matcher(Support.body(drupalSource));
            if (m.find()) {
                raise("60569/drupal-version-source", "Drupal " + m.group(1) + " (Drupal.php source)", drupalSource, Alert.CONFIDENCE_HIGH);
            }
        }
    }

    private void raise(String ref, String evidence, HttpMessage msg, int confidence) {
        Thresholds.raise(
                newAlert()
                        .setAlertRef(ref)
                        .setName(RuleSupport.msg(messageKey() + "alert.name"))
                        .setRisk(Alert.RISK_INFO)
                        .setConfidence(confidence)
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setAttack(RuleSupport.requestTarget(msg))
                        .setEvidence(evidence)
                        .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                        .setMessage(msg),
                getAlertThreshold());
    }
}
