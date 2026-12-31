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
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** 60562 - WordPress core/component version detection from metadata and text/XML docs. */
public class WordPressVersionRule extends AbstractKeyedHostRule {

    private static final Pattern META =
            Pattern.compile("(?i)<meta\\b[^<>]{0,300}?name=[\"']generator[\"'][^<>]{0,300}?content=[\"']WordPress\\s+([0-9][0-9A-Za-z._-]*)");
    private static final Pattern VERSION_PHP =
            Pattern.compile("\\$wp_version\\s*=\\s*['\"]([^'\"]+)['\"]");
    private static final Pattern FEED =
            Pattern.compile("(?i)wordpress\\.org/\\?v=([0-9][^<\"'\\s]+)");
    private static final Pattern FEED_ATOM =
            Pattern.compile("(?i)<generator[^>]+version=[\"']([0-9][^\"']+)[\"']");
    private static final Pattern ASSET_VER =
            Pattern.compile("(?i)/(?:wp-includes|wp-admin)/[^\"'\\s>]+\\?ver=([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)");
    private static final Pattern README_VERSION =
            Pattern.compile("(?i)\\bVersion\\s+([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)");
    private static final Pattern PLUGIN_SLUG =
            Pattern.compile("/wp-content/(plugins|themes)/([a-zA-Z0-9_-]+)/");

    private record Hit(String version, String source, int confidence, HttpMessage message) {}

    public WordPressVersionRule() {
        super(
                60562,
                "wordpress",
                Alert.RISK_INFO,
                Alert.CONFIDENCE_HIGH,
                200,
                13,
                Category.INFO_GATHER,
                "OWASP_2025_A06");
    }

    @Override
    public void scan() {
        Map<String, Hit> hits = new LinkedHashMap<>();
        String baseBody = Support.body(getBaseMsg());
        find(META, baseBody, "generator-meta", hits, 3, getBaseMsg());
        HttpMessage vphp = get("/wp-includes/version.php");
        if (vphp != null && Support.status(vphp) == 200) {
            find(VERSION_PHP, Support.body(vphp), "version.php-source", hits, 4, vphp);
        }
        if (isStop()) return;
        for (String feedPath : new String[] {"/feed/", "/?feed=rss2", "/comments/feed/"}) {
            HttpMessage feed = get(feedPath);
            if (feed != null && Support.status(feed) == 200) {
                find(FEED, Support.body(feed), "feed", hits, 3, feed);
                find(FEED_ATOM, Support.body(feed), "feed", hits, 3, feed);
            }
            if (isStop()) return;
        }
        HttpMessage login = get("/wp-login.php");
        if (login != null && Support.status(login) == 200) {
            Matcher m = ASSET_VER.matcher(Support.fullResponse(login));
            Set<String> versions = new LinkedHashSet<>();
            while (m.find()) {
                versions.add(m.group(1));
            }
            if (versions.size() == 1) {
                String version = versions.iterator().next();
                hits.putIfAbsent(version, new Hit(version, "core-assets", 2, login));
            }
        }
        HttpMessage readme = get("/readme.html");
        if (readme != null && Support.status(readme) == 200) {
            String body = Support.body(readme);
            if (body.contains("WordPress") && (body.contains("ReadMe") || body.contains("Semantic Personal Publishing Platform"))) {
                Matcher m = README_VERSION.matcher(body);
                if (m.find()) {
                    hits.putIfAbsent(m.group(1), new Hit(m.group(1), "readme.html", 1, readme));
                } else {
                    raise("60562/readme-exposed", "readme.html exposure", "readme.html accessible", readme, Alert.RISK_INFO, Alert.CONFIDENCE_HIGH);
                }
            }
        }
        if (baseBody.contains("/wp-content/")) {
            Matcher slugMatcher = PLUGIN_SLUG.matcher(baseBody);
            Set<String> seen = new LinkedHashSet<>();
            int count = 0;
            while (slugMatcher.find() && count < 5) {
                String type = slugMatcher.group(1);
                String slug = slugMatcher.group(2);
                if (!seen.add(type + "/" + slug)) continue;
                count++;
                String path = "/wp-content/" + type + "/" + slug + "/readme.txt";
                HttpMessage rm = get(path);
                boolean reported = false;
                if (rm != null && Support.status(rm) == 200) {
                    String rb = Support.body(rm);
                    Matcher vm = Pattern.compile("(?im)^(?:Stable tag|Version)\\s*:\\s*([^\\s]+)").matcher(rb);
                    if (vm.find() && rb.contains("===")) {
                        raiseComponent(type, type.equals("plugins") ? "plugin-readme" : "theme-readme",
                                type + " " + slug + " version " + vm.group(1), path, rm);
                        reported = true;
                    }
                }
                if (!reported && type.equals("themes")) {
                    String stylePath = "/wp-content/themes/" + slug + "/style.css";
                    HttpMessage style = get(stylePath);
                    if (style != null && Support.status(style) == 200) {
                        String sb = Support.body(style);
                        Matcher tm = Pattern.compile("(?im)^\\s*Theme Name\\s*:\\s*(.+)$").matcher(sb);
                        Matcher vm = Pattern.compile("(?im)^\\s*Version\\s*:\\s*([^\\s]+)").matcher(sb);
                        if (tm.find() && vm.find()) {
                            raiseComponent(type, "theme-style", "theme " + slug + " version " + vm.group(1),
                                    stylePath, style);
                        }
                    }
                }
            }
        }
        String chosenVersion = null;
        String chosenSource = null;
        HttpMessage chosenMessage = null;
        int best = -1;
        boolean conflict = false;
        for (Hit h : hits.values()) {
            if (h.confidence() > best) {
                best = h.confidence();
                chosenVersion = h.version();
                chosenSource = h.source();
                chosenMessage = h.message();
            }
            if (chosenVersion != null && !chosenVersion.equals(h.version())) {
                conflict = true;
            }
        }
        if (chosenVersion != null) {
            String ref = switch (chosenSource) {
                case "version.php-source" -> "60562/core-version-source";
                case "feed" -> "60562/core-version-feed";
                case "core-assets" -> "60562/core-version-assets";
                case "readme.html" -> "60562/core-readme-requirements";
                default -> "60562/core-version-generator";
            };
            int conf = best >= 3 ? Alert.CONFIDENCE_HIGH : Alert.CONFIDENCE_MEDIUM;
            if (conflict) conf = Alert.CONFIDENCE_LOW;
            String evidence = "WordPress " + chosenVersion + " (" + chosenSource + ")";
            Thresholds.raise(
                    newAlert()
                            .setAlertRef(ref)
                            .setName(RuleSupport.msg(messageKey() + "alert.name"))
                            .setRisk(Alert.RISK_INFO)
                            .setConfidence(conf)
                            .setDescription(getDescription())
                            .setSolution(getSolution())
                            .setReference(getReference())
                            .setCweId(getCweId())
                            .setWascId(getWascId())
                            .setTags(getAlertTags())
                            .setAttack(chosenSource)
                            .setEvidence(evidence)
                            .setOtherInfo(conflict ? "Conflicting version sources observed; verify manually." : RuleSupport.msg(messageKey() + "otherinfo"))
                            .setMessage(chosenMessage == null ? getBaseMsg() : chosenMessage),
                    getAlertThreshold());
        }
    }

    private void raiseComponent(String type, String ref, String evidence, String path, HttpMessage msg) {
        Thresholds.raise(
                newAlert()
                        .setAlertRef("60562/" + ref)
                        .setName(RuleSupport.msg(messageKey() + "component.name"))
                        .setRisk(Alert.RISK_INFO)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setAttack(path)
                        .setEvidence(evidence)
                        .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                        .setMessage(msg),
                getAlertThreshold());
    }

    private static void find(
            Pattern pattern,
            String text,
            String source,
            Map<String, Hit> hits,
            int confidence,
            HttpMessage msg) {
        if (text == null) return;
        Matcher m = pattern.matcher(text);
        if (m.find()) {
            String v = m.group(1);
            hits.putIfAbsent(v, new Hit(v, source, confidence, msg));
        }
    }

    private void raise(String ref, String name, String attack, HttpMessage msg, int risk, int confidence) {
        Thresholds.raise(
                newAlert()
                        .setAlertRef(ref)
                        .setName(name)
                        .setRisk(risk)
                        .setConfidence(confidence)
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setAttack(attack)
                        .setEvidence(attack)
                        .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                        .setMessage(msg),
                getAlertThreshold());
    }
}
