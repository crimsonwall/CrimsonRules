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
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** 60549 - PHP-CGI CVE-2024-4577 pure PHP arithmetic marker. */
public class PhpCgiCveRule extends AbstractKeyedHostRule {

    private static final String[] PATHS = {
        "/php-cgi/php-cgi.exe", "/index.php", "/test.php", "/test.hello"
    };
    private static final String QUERY =
            "%ADd+cgi.force_redirect%3d0+%ADd+cgi.redirect_status_env+%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input";

    public PhpCgiCveRule() {
        super(
                60549,
                "phpcgi",
                Alert.RISK_HIGH,
                Alert.CONFIDENCE_HIGH,
                78,
                20,
                Category.INJECTION,
                "OWASP_2025_A05");
    }

    @Override
    public void scan() {
        int x = Support.randomInt(1000, 9999);
        int y = Support.randomInt(1000, 9999);
        String product = Integer.toString(x * y);
        String body = "<?php echo (" + x + "*" + y + "); ?>";
        for (String path : PATHS) {
            if (isStop()) {
                return;
            }
            HttpMessage msg = doRequest("POST", path, QUERY, body, "application/x-www-form-urlencoded",
                    null, true, false, false, false);
            if (msg != null && Support.status(msg) == 200
                    && Support.body(msg).contains(product)
                    && !Support.body(msg).contains(x + "*" + y)) {
                Thresholds.raise(
                        newAlert()
                                .setAlertRef("60549/php-cgi-arg-injection")
                                .setName(RuleSupport.msg(messageKey() + "alert.name"))
                                .setRisk(Alert.RISK_HIGH)
                                .setConfidence(Alert.CONFIDENCE_HIGH)
                                .setDescription(getDescription())
                                .setSolution(getSolution())
                                .setReference(getReference())
                                .setCweId(getCweId())
                                .setWascId(getWascId())
                                .setTags(getAlertTags())
                                .setAttack("POST " + path + " (CVE-2024-4577 query)")
                                .setEvidence(product)
                                .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                                .setMessage(msg),
                        getAlertThreshold());
                return;
            }
        }
    }
}
