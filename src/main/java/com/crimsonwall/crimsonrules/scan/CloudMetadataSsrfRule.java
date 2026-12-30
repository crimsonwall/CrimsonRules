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

import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Support;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** 60523 - parameter-based cloud metadata SSRF read-only checks. */
public class CloudMetadataSsrfRule extends AbstractKeyedParamRule {

    private static final Set<String> URLISH_PARAMS =
            Set.of(
                    "url", "uri", "u", "link", "src", "img", "image", "dest", "destination",
                    "redirect", "redir", "next", "return", "callback", "webhook", "fetch",
                    "feed", "host", "domain", "target", "proxy", "path", "file", "load",
                    "page", "site", "out");
    private static final Pattern URL_VALUE = Pattern.compile("(?i)^https?://");
    private static final Pattern AWS_LIST =
            Pattern.compile("(?im)^(ami-id|instance-id|hostname|iam/|placement/|security-credentials)");
    private static final Pattern AZURE =
            Pattern.compile("(?i)(azEnvironment|vmId|subscriptionId|\\\"compute\\\"|Required metadata header)");
    private static final Pattern GCP =
            Pattern.compile("(?i)(Missing Metadata-Flavor|computeMetadata|project-id|instance/)");

    public CloudMetadataSsrfRule() {
        super(
                60523,
                "cloudmetadata",
                Alert.RISK_HIGH,
                Alert.CONFIDENCE_MEDIUM,
                918,
                20,
                Category.INJECTION,
                "OWASP_2025_A05");
    }

    @Override
    public void scan(HttpMessage msg, String param, String value) {
        boolean relevant =
                URLISH_PARAMS.contains(param.toLowerCase(Locale.ROOT))
                        || (value != null && URL_VALUE.matcher(value).find())
                        || getAttackStrength().ordinal() >= 2;
        if (!relevant) {
            return;
        }
        if (isStop()) {
            return;
        }
        HttpMessage control =
                sendParam(param, "http://127.0.0.1:9/crimsonrules-control");
        int controlStatus = control == null ? 0 : Support.status(control);
        HttpMessage aws = sendParam(param, "http://169.254.169.254/latest/meta-data/");
        if (aws != null) {
            int st = Support.status(aws);
            String body = Support.body(aws);
            if (st == 200 && AWS_LIST.matcher(body).find()) {
                raise("60523/aws", "AWS IMDSv1 metadata listing", param, aws, Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH);
                return;
            }
            if (st == 401 && controlStatus != 401) {
                raise("60523/aws-imdsv2", "AWS IMDS reachable (IMDSv2 enforced)", param, aws, Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM);
                return;
            }
        }
        if (isStop() || getAttackStrength().ordinal() < 1) {
            return;
        }
        HttpMessage azure =
                sendParam(
                        param,
                        "http://169.254.169.254/metadata/instance?api-version=2021-02-01");
        if (azure != null) {
            int st = Support.status(azure);
            String body = Support.body(azure);
            if ((st == 200 && AZURE.matcher(body).find())
                    || (st == 400 && body.contains("Required metadata header"))) {
                raise("60523/azure", "Azure IMDS reachable", param, azure, Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM);
                return;
            }
        }
        HttpMessage gcp = sendParam(param, "http://metadata.google.internal/computeMetadata/v1/");
        if (gcp != null) {
            int st = Support.status(gcp);
            String body = Support.body(gcp);
            if ((st == 403 && body.contains("Missing Metadata-Flavor"))
                    || (st == 200 && GCP.matcher(body).find())) {
                raise("60523/gcp", "GCP metadata server reachable", param, gcp, Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM);
            }
        }
    }

    private void raise(String ref, String attack, String param, HttpMessage msg, int risk, int confidence) {
        newAlert()
                .setAlertRef(ref)
                .setName(RuleSupport.msg(messageKey() + "alert.name"))
                .setRisk(risk)
                .setConfidence(confidence)
                .setDescription(getDescription())
                .setSolution(getSolution())
                .setReference(getReference())
                .setCweId(getCweId())
                .setWascId(getWascId())
                .setTags(getAlertTags())
                .setParam(param)
                .setAttack(attack)
                .setEvidence(Support.snippetAround(Support.body(msg), "metadata", 80))
                .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                .setMessage(msg)
                .raise();
    }
}
