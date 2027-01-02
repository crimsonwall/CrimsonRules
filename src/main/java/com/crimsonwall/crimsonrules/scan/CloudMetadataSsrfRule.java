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

import com.crimsonwall.crimsonrules.support.OastSupport;
import com.crimsonwall.crimsonrules.support.Thresholds;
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
            Pattern.compile("(?i)(Missing Metadata-Flavor|project-id|instance/)");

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
                        || Support.level(getAttackStrength()) >= 2;
        if (!relevant) {
            return;
        }
        if (isStop()) {
            return;
        }
        HttpMessage control =
                sendParam(param, "http://127.0.0.1:9/crimsonrules-control");
        int controlStatus = control == null ? 0 : Support.status(control);
        // Markers that the page already shows do not prove anything.
        String known = Support.body(getBaseMsg());
        if (control != null) {
            known = known + "\n" + withoutPayload(control, "http://127.0.0.1:9/crimsonrules-control");
        }
        String awsUrl = "http://169.254.169.254/latest/meta-data/";
        HttpMessage aws = sendParam(param, awsUrl);
        if (aws != null) {
            int st = Support.status(aws);
            if (st == 200 && newMarkers(AWS_LIST, withoutPayload(aws, awsUrl), known) >= 2) {
                raise("60523/aws", "AWS IMDSv1 metadata listing", param, aws, Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH);
                return;
            }
            if (st == 401 && controlStatus != 401) {
                raise("60523/aws-imdsv2", "AWS IMDS reachable (IMDSv2 enforced)", param, aws, Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM);
                return;
            }
        }
        if (isStop() || Support.level(getAttackStrength()) < 1) {
            return;
        }
        String azureUrl = "http://169.254.169.254/metadata/instance?api-version=2021-02-01";
        HttpMessage azure = sendParam(param, azureUrl);
        if (azure != null) {
            int st = Support.status(azure);
            String body = withoutPayload(azure, azureUrl);
            if ((st == 200 && newMarkers(AZURE, body, known) > 0)
                    || (st == 400 && body.contains("Required metadata header") && controlStatus != 400)) {
                raise("60523/azure", "Azure IMDS reachable", param, azure, Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM);
                return;
            }
        }
        String gcpUrl = "http://metadata.google.internal/computeMetadata/v1/";
        HttpMessage gcp = sendParam(param, gcpUrl);
        if (gcp != null) {
            int st = Support.status(gcp);
            String body = withoutPayload(gcp, gcpUrl);
            if ((st == 403 && body.contains("Missing Metadata-Flavor") && controlStatus != 403)
                    || (st == 200 && newMarkers(GCP, body, known) > 0)) {
                raise("60523/gcp", "GCP metadata server reachable", param, gcp, Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM);
                return;
            }
        }
        if (isStop() || Support.level(getAttackStrength()) < 1 || !OastSupport.available()) {
            return;
        }
        raiseOob(param);
    }

    /**
     * Registers an out-of-band (OOB) alert and sends one probe with the callback host.
     *
     * <p>ZAP raises the alert later, on its own, if the target fetches the callback host. This
     * method never raises the alert itself.
     */
    private void raiseOob(String param) {
        // The request about to be sent for this parameter. The host is not known yet: the OOB
        // payload comes back only after the alert is registered below.
        HttpMessage probe = getNewMsg();
        String host =
                OastSupport.newCallbackHost(
                        newAlert()
                                .setAlertRef("60523/oob")
                                .setName(RuleSupport.msg(messageKey() + "alert.name"))
                                .setRisk(Alert.RISK_HIGH)
                                .setConfidence(Alert.CONFIDENCE_HIGH)
                                .setDescription(getDescription())
                                .setSolution(getSolution())
                                .setReference(getReference())
                                .setCweId(getCweId())
                                .setWascId(getWascId())
                                .setTags(getAlertTags())
                                .setParam(param)
                                .setAttack("http://<oob-callback-host>/")
                                .setEvidence(RuleSupport.msg(messageKey() + "oob.evidence"))
                                .setOtherInfo(RuleSupport.msg(messageKey() + "oob.otherinfo"))
                                .setMessage(probe));
        if (host == null) {
            // No OOB service available, or registration failed. Send nothing further.
            return;
        }
        sendParam(param, "http://" + host + "/");
    }

    // Removes the echoed payload, so that a reflected parameter cannot match a marker.
    static String withoutPayload(HttpMessage msg, String payload) {
        String body = Support.body(msg);
        String encoded = java.net.URLEncoder.encode(payload, java.nio.charset.StandardCharsets.UTF_8);
        for (String form :
                new String[] {payload, encoded, payload.replace("/", "\\/"), payload.replace("&", "&amp;")}) {
            body = body.replace(form, "");
        }
        return body;
    }

    /** Counts the different markers of the body that the known text does not have. */
    static int newMarkers(Pattern pattern, String body, String known) {
        java.util.Set<String> found = new java.util.HashSet<>();
        java.util.regex.Matcher m = pattern.matcher(body);
        String lower = known.toLowerCase(Locale.ROOT);
        while (m.find() && found.size() < 10) {
            String marker = m.group().toLowerCase(Locale.ROOT);
            if (!lower.contains(marker)) {
                found.add(marker);
            }
        }
        return found.size();
    }

    private void raise(String ref, String attack, String param, HttpMessage msg, int risk, int confidence) {
        Thresholds.raise(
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
                        .setMessage(msg),
                getAlertThreshold());
    }
}
