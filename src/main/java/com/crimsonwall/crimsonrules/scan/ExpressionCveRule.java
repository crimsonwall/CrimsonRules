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
import java.util.Map;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** 60529 - product-gated expression-evaluation CVE family (arithmetic markers only). */
public class ExpressionCveRule extends AbstractKeyedHostRule {

    public ExpressionCveRule() {
        super(
                60529,
                "expressioncve",
                Alert.RISK_HIGH,
                Alert.CONFIDENCE_MEDIUM,
                94,
                20,
                Category.INJECTION,
                "OWASP_2025_A05");
    }

    @Override
    public void scan() {
        int x = Support.randomInt(1000, 9999);
        int y = Support.randomInt(1000, 9999);
        String product = Integer.toString(x * y);
        // CVE-2021-26084 Confluence queryString OGNL
        HttpMessage cf = doRequest("POST", "/pages/createpage-entervariables.action", "SpaceKey=x",
                "queryString=aaaa'%2b#{" + x + "*" + y + "}%2b'bbb", "application/x-www-form-urlencoded",
                null, true, false, false, false);
        if (cf != null && Support.body(cf).contains(product) && !Support.body(cf).contains(x + "*" + y)) {
            raise("60529/confluence-26084", "CVE-2021-26084", "POST queryString=...", product, cf);
            return;
        }
        if (isStop()) return;
        // CVE-2022-26134 Confluence URL-path OGNL: set a unique response header, no Runtime exec.
        String header = "X-CrimsonRules-" + Support.randomString(6);
        String expr = "%24%7B(%23a%3D" + x + "*" + y + ").(%40com.opensymphony.webwork.ServletActionContext%40getResponse().setHeader(%22" + header + "%22,%23a))%7D/";
        HttpMessage c2 = doRequest("GET", "/" + expr, "", null, null, null, true, true, false, false);
        if (c2 != null && (Support.headersAndStatus(c2).contains(product) || Support.body(c2).contains(product))) {
            raise("60529/confluence-26134", "CVE-2022-26134", "GET path OGNL expression", product, c2);
            return;
        }
        if (isStop()) return;
        // CVE-2022-22963 Spring Cloud Function SpEL routing-expression header.
        HttpMessage scf = doRequest("POST", "/functionRouter", "", "crimson=1", "application/x-www-form-urlencoded",
                Map.of("spring.cloud.function.routing-expression", "T(java.lang.Math).abs(" + x + "*" + y + ")"),
                true, false, false, false);
        if (scf != null && Support.body(scf).contains(product)) {
            raise("60529/spring-cloud-function-22963", "CVE-2022-22963", "spring.cloud.function.routing-expression header", product, scf);
            return;
        }
        if (isStop()) return;
        // CVE-2023-22527 Confluence text-inline.vm arithmetic marker.
        HttpMessage c3 = doRequest("POST", "/template/aui/text-inline.vm", "",
                "label=aaaa'%2b#{" + x + "*" + y + "}%2b'bbb", "application/x-www-form-urlencoded",
                null, true, false, false, false);
        if (c3 != null && Support.body(c3).contains(product)) {
            raise("60529/confluence-22527", "CVE-2023-22527", "POST text-inline.vm label marker", product, c3);
            return;
        }
        if (isStop()) return;
        // CVE-2024-36401 GeoServer: product fingerprint only; no XPath/exec payload is sent.
        HttpMessage gs = doRequest("GET", "/geoserver/web/", "", null, null, null, true, false, false, false);
        if (isProduct(gs, "geoserver", "geotools")) {
            fingerprint("60529/geoserver-36401", "CVE-2024-36401", "GeoServer", gs);
            return;
        }
        if (isStop()) return;
        // CVE-2024-38856 Apache OFBiz: product fingerprint only; no expression is evaluated.
        HttpMessage ofbiz = doRequest("GET", "/webtools/control/main", "", null, null, null, true, false, false, false);
        if (isProduct(ofbiz, "ofbiz")) {
            fingerprint("60529/ofbiz-38856", "CVE-2024-38856", "Apache OFBiz", ofbiz);
            return;
        }
        if (isStop()) return;
        // CVE-2024-4040 CrushFTP: product fingerprint only; no template/VFS payload is sent.
        HttpMessage crush = doRequest("GET", "/", "", null, null, null, true, false, false, false);
        if (crush != null && containsAny(crush, "crushftp")) {
            fingerprint("60529/crushftp-4040", "CVE-2024-4040", "CrushFTP", crush);
        }
    }

    private static boolean containsAny(HttpMessage msg, String... names) {
        String text = Support.fullResponse(msg).toLowerCase(java.util.Locale.ROOT);
        for (String name : names) {
            if (text.contains(name)) {
                return true;
            }
        }
        return false;
    }

    // The name must be in the answer for this path, not in every answer of the site.
    private boolean isProduct(HttpMessage msg, String... names) {
        return msg != null
                && Support.status(msg) == 200
                && containsAny(msg, names)
                // The control is at the root. A product can serve its default page for any
                // unknown path below its own folder.
                && !matchesRandomPath(
                        msg,
                        "/crimson-{random}",
                        null,
                        null,
                        true,
                        false,
                        other -> Support.status(other) == 200 && containsAny(other, names));
    }

    // A product name shows no vulnerability. Report it as information only.
    private void fingerprint(String ref, String cve, String product, HttpMessage msg) {
        Thresholds.raise(
                newAlert()
                        .setAlertRef(ref)
                        .setName(RuleSupport.msg(messageKey() + "fingerprint.name", product, cve))
                        .setRisk(Alert.RISK_INFO)
                        .setConfidence(Alert.CONFIDENCE_LOW)
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setAttack("Product fingerprint only. No exploit payload was sent.")
                        .setEvidence(RuleSupport.evidenceFor(msg, null, product))
                        .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                        .setMessage(msg),
                getAlertThreshold());
    }

    private void raise(String ref, String cve, String attack, String product, HttpMessage msg) {
        Thresholds.raise(
                newAlert()
                        .setAlertRef(ref)
                        .setName(RuleSupport.msg(messageKey() + "alert.name", cve))
                        .setRisk(Alert.RISK_HIGH)
                        .setConfidence(Alert.CONFIDENCE_MEDIUM)
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setAttack(attack)
                        .setEvidence(RuleSupport.evidenceFor(msg, null, product))
                        .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                        .setMessage(msg),
                getAlertThreshold());
    }
}
