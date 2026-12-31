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
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** 60570 - same-origin source map and build manifest exposure. */
public class SourceMapRule extends AbstractKeyedHostRule {

    private static final Pattern SCRIPT = Pattern.compile("(?i)(?:src|href)=[\"']([^\"'?#]+\\.(?:js|mjs|css))[\"']");

    public SourceMapRule() {
        super(
                60570,
                "sourcemap",
                Alert.RISK_INFO,
                Alert.CONFIDENCE_HIGH,
                538,
                13,
                Category.INFO_GATHER,
                "OWASP_2025_A06");
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null) return;
        String body = Support.body(base);
        Set<String> assets = new LinkedHashSet<>();
        Matcher m = SCRIPT.matcher(body);
        while (m.find() && assets.size() < 8) {
            String a = m.group(1);
            if (a.startsWith("//") || a.contains("://")) continue;
            assets.add(a.startsWith("/") ? a : RuleSupport.baseDir(base) + a);
        }
        for (String asset : assets) {
            if (isStop()) return;
            HttpMessage map = get(asset + ".map");
            if (map == null || Support.status(map) != 200) continue;
            String mb = Support.body(map);
            if (mb.contains("\"version\"") && (mb.contains("\"sources\"") || mb.contains("\"mappings\""))) {
                raise("60570/source-map", asset + ".map", map);
            }
        }
        for (String path : new String[] {"/asset-manifest.json", "/build-manifest.json", "/.next/build-manifest.json"}) {
            if (isStop()) return;
            HttpMessage manifest = get(path);
            if (manifest != null && Support.status(manifest) == 200
                    && Support.body(manifest).trim().startsWith("{")
                    && (Support.body(manifest).contains("\"files\"") || Support.body(manifest).contains("\"pages\""))) {
                raise("60570/build-manifest", path, manifest);
            }
        }
    }

    private void raise(String ref, String evidence, HttpMessage msg) {
        Thresholds.raise(
                newAlert()
                        .setAlertRef(ref)
                        .setName(RuleSupport.msg(messageKey() + "alert.name"))
                        .setRisk(Alert.RISK_INFO)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setAttack(evidence)
                        .setEvidence(evidence)
                        .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                        .setMessage(msg),
                getAlertThreshold());
    }
}
