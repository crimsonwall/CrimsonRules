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
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Support;
import java.util.Locale;
import java.util.regex.Pattern;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** 60524 - read-only cloud storage bucket exposure / takeover checks. */
public class BucketExposureRule extends AbstractKeyedHostRule {

    private static final Pattern S3_LIST = Pattern.compile("(?i)<ListBucketResult");
    private static final Pattern S3_ACL = Pattern.compile("(?i)groups/global/AllUsers");
    private static final Pattern S3_DANGLING = Pattern.compile("(?i)NoSuchBucket");
    private static final Pattern AZURE_LIST = Pattern.compile("(?i)<EnumerationResults");

    public BucketExposureRule() {
        super(
                60524,
                "bucketexposure",
                Alert.RISK_MEDIUM,
                Alert.CONFIDENCE_MEDIUM,
                732,
                15,
                Category.INFO_GATHER,
                "OWASP_2025_A05");
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        String host;
        try {
            host = base.getRequestHeader().getHostName().toLowerCase(Locale.ROOT);
        } catch (Exception e) {
            return;
        }
        if (host.contains(".s3") || host.contains("s3.amazonaws.com")) {
            checkS3("/", "list-type=2", "60524/s3-list", S3_LIST, "S3 bucket is anonymously listable", Alert.RISK_MEDIUM);
            if (isStop()) return;
            checkS3("/", "acl", "60524/s3-acl", S3_ACL, "S3 bucket grants AllUsers ACL access", Alert.RISK_MEDIUM);
            if (isStop()) return;
            checkS3("/", "", "60524/s3-takeover", S3_DANGLING, "Referenced S3 bucket does not exist (takeover candidate)", Alert.RISK_HIGH);
        } else if (host.equals("storage.googleapis.com") || host.endsWith(".storage.googleapis.com")) {
            HttpMessage msg = get("/");
            if (msg != null) {
                String body = Support.body(msg);
                if (Support.status(msg) == 200 && body.contains("ListBucketResult")) {
                    raise("60524/gcs-list", "GCS bucket is anonymously listable", msg, Alert.RISK_MEDIUM);
                } else if (Support.status(msg) == 404 && body.contains("NoSuchBucket")) {
                    raise("60524/gcs-takeover", "GCS bucket does not exist (takeover candidate)", msg, Alert.RISK_HIGH);
                }
            }
        } else if (host.endsWith(".blob.core.windows.net")) {
            String path;
            try {
                path = base.getRequestHeader().getURI().getPath();
            } catch (Exception e) {
                return;
            }
            // A private container also answers 404, so a 404 is not a takeover sign.
            String container = firstSegment(path);
            HttpMessage msg = doRequest("GET", container, "restype=container&comp=list", null, null, null, true, false, false, false);
            if (msg != null) {
                String body = Support.body(msg);
                if (Support.status(msg) == 200 && AZURE_LIST.matcher(body).find()) {
                    raise("60524/azure-list", "Azure Blob container is anonymously listable", msg, Alert.RISK_MEDIUM);
                }
            }
        }
        // Third-party buckets discovered in the response are only fetched with explicit opt-in,
        // a host allow-list match and (when a context exists) in-scope status.
        if (CrimsonRulesConfig.ALLOW_THIRD_PARTY_BUCKETS.get()) {
            String body = Support.body(base);
            java.util.regex.Matcher m = Pattern.compile(
                            "https?://[a-zA-Z0-9.-]+\\.(?:s3[.-][a-zA-Z0-9-]*\\.amazonaws\\.com|storage\\.googleapis\\.com|blob\\.core\\.windows\\.net)[^\\s\"'<>]*")
                    .matcher(body);
            int count = 0;
            java.util.Set<String> seen = new java.util.HashSet<>();
            while (m.find() && count < 5 && !isStop()) {
                String url = m.group();
                if (!seen.add(url)) continue;
                count++;
                HttpMessage msg = fetchThirdParty(url);
                if (msg == null) continue;
                String rb = Support.body(msg);
                if (Support.status(msg) == 200 && S3_LIST.matcher(rb).find()) {
                    raise("60524/third-party-s3-list", "Allow-listed third-party S3 bucket is anonymously listable: " + url, msg, Alert.RISK_MEDIUM);
                } else if (Support.status(msg) == 200 && AZURE_LIST.matcher(rb).find()) {
                    raise("60524/third-party-azure-list", "Allow-listed third-party Azure container is anonymously listable: " + url, msg, Alert.RISK_MEDIUM);
                } else if (Support.status(msg) == 200 && S3_ACL.matcher(rb).find()) {
                    raise("60524/third-party-s3-acl", "Allow-listed third-party bucket grants AllUsers ACL access: " + url, msg, Alert.RISK_MEDIUM);
                }
            }
        }
    }

    static String firstSegment(String path) {
        String[] parts = path == null ? new String[0] : path.split("/");
        return parts.length < 2 ? "/" : "/" + parts[1];
    }

    private HttpMessage fetchThirdParty(String url) {
        try {
            org.apache.commons.httpclient.URI uri = new org.apache.commons.httpclient.URI(url, true);
            String scheme = uri.getScheme();
            String host = uri.getHost();
            if (host == null
                    || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))
                    || !CrimsonRulesConfig.thirdPartyHostAllowed(host)) {
                return null;
            }
            org.parosproxy.paros.model.Session session =
                    org.parosproxy.paros.model.Model.getSingleton() == null
                            ? null
                            : org.parosproxy.paros.model.Model.getSingleton().getSession();
            if (session != null && !session.isInScope(url)) {
                return null;
            }
            HttpMessage msg = new HttpMessage(uri);
            msg.getRequestHeader().setHeader(org.parosproxy.paros.network.HttpHeader.AUTHORIZATION, null);
            msg.getRequestHeader().setHeader(org.parosproxy.paros.network.HttpHeader.COOKIE, null);
            msg.getRequestHeader().setHeader("Proxy-Authorization", null);
            sendAndReceive(msg, false);
            return msg;
        } catch (Exception e) {
            return null;
        }
    }

    private void checkS3(String path, String query, String ref, Pattern pattern, String other, int risk) {
        HttpMessage msg = doRequest("GET", path, query, null, null, null, true, false, false, false);
        if (msg == null) {
            return;
        }
        if (pattern.matcher(Support.body(msg)).find()) {
            raise(ref, other, msg, risk);
        }
    }

    private void raise(String ref, String attack, HttpMessage msg, int risk) {
        Thresholds.raise(
                newAlert()
                        .setAlertRef(ref)
                        .setName(RuleSupport.msg(messageKey() + "alert.name"))
                        .setRisk(risk)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setAttack(attack)
                        .setEvidence(Support.snippetAround(Support.body(msg), "<", 80))
                        .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                        .setMessage(msg),
                getAlertThreshold());
    }

    // A finding means that the access works without authentication.
    @Override
    protected boolean needsAnonymous() {
        return true;
    }
}
