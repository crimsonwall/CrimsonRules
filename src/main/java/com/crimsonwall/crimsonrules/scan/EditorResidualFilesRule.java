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
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** 60525 - editor swap/lock/backup files and uncovered config disclosures. */
public class EditorResidualFilesRule extends AbstractKeyedHostRule {

    private record Sig(String ref, String path, Pattern pattern, int risk, int confidence, String name) {}

    public EditorResidualFilesRule() {
        super(
                60525,
                "editorfiles",
                Alert.RISK_MEDIUM,
                Alert.CONFIDENCE_MEDIUM,
                538,
                13,
                Category.INFO_GATHER,
                "OWASP_2025_A02");
    }

    @Override
    public void scan() {
        HttpMessage control = get("/crimsonrules-nonexistent-" + Support.randomString(10));
        if (control != null && Support.status(control) == 200) {
            return;
        }
        String basePath = "";
        try {
            basePath = getBaseMsg().getRequestHeader().getURI().getPath();
        } catch (Exception ignored) {
        }
        String dir = basePath != null && basePath.lastIndexOf('/') > 0
                ? basePath.substring(0, basePath.lastIndexOf('/') + 1)
                : "/";
        String file = basePath != null && basePath.lastIndexOf('/') >= 0
                ? basePath.substring(basePath.lastIndexOf('/') + 1)
                : "";
        Set<String> dirs = new LinkedHashSet<>();
        dirs.add(dir);
        if (dir.length() > 1) {
            String trimmed = dir.substring(0, dir.length() - 1);
            int parentSlash = trimmed.lastIndexOf('/');
            if (parentSlash > 0) {
                dirs.add(trimmed.substring(0, parentSlash + 1));
            }
            dirs.add("/");
        }
        if (basePath != null && basePath.length() > 1) {
            Matcher linkDir = Pattern.compile("(?i)(?:href|src)\\s*=\\s*[\"'](/[^\"'?#\\s]+/)")
                    .matcher(Support.fullResponse(getBaseMsg()));
            while (linkDir.find() && dirs.size() < 3) {
                dirs.add(linkDir.group(1));
            }
        }
        List<Sig> probes = new ArrayList<>();
        Pattern vim = Pattern.compile("(?s)^b0VIM");
        Pattern backup = Pattern.compile("(?s).{10,}");
        for (String d : dirs) {
            if (!file.isBlank() && d.equals(dir)) {
                String dot = "." + file;
                probes.add(new Sig("60525/vim-swap", d + "." + dot + ".swp", vim, Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH, "Vim Swap File Disclosure"));
                probes.add(new Sig("60525/vim-swap", d + "." + dot + ".swo", vim, Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH, "Vim Swap File Disclosure"));
                probes.add(new Sig("60525/vim-swap", d + "." + dot + ".swn", vim, Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH, "Vim Swap File Disclosure"));
                probes.add(new Sig("60525/emacs-autosave", d + "#" + file + "#", backup, Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM, "Emacs Autosave File"));
                probes.add(new Sig("60525/emacs-lock", d + ".#" + file, Pattern.compile("(?m)^[A-Za-z0-9_.-]+@[A-Za-z0-9.-]+\\.[0-9]+$"), Alert.RISK_LOW, Alert.CONFIDENCE_MEDIUM, "Emacs Lock File"));
                probes.add(new Sig("60525/editor-backup", d + file + ".save", backup, Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM, "Editor Backup File"));
                probes.add(new Sig("60525/editor-backup", d + file + ".bak", backup, Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM, "Editor Backup File"));
                probes.add(new Sig("60525/editor-backup", d + file + ".orig", backup, Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM, "Editor Backup File"));
                probes.add(new Sig("60525/editor-backup", d + file + "~", backup, Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM, "Editor Backup File"));
                probes.add(new Sig("60525/mac-appledouble", d + "._" + file, Pattern.compile("(?s)^\\x00\\x05\\x16\\x07"), Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM, "AppleDouble Metadata File"));
            }
            probes.add(new Sig("60525/config", d + "web.config", Pattern.compile("(?i)<configuration"), Alert.RISK_MEDIUM, Alert.CONFIDENCE_HIGH, "ASP.NET web.config Disclosure"));
            probes.add(new Sig("60525/config", d + "appsettings.json", Pattern.compile("(?i)\"(Logging|ConnectionStrings|AllowedHosts)\""), Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH, "ASP.NET appsettings.json Disclosure"));
            probes.add(new Sig("60525/config", d + "settings.py", Pattern.compile("(?i)(SECRET_KEY|DEBUG\\s*=|DATABASES)"), Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH, "Django settings.py Disclosure"));
            probes.add(new Sig("60525/config", d + ".vscode/settings.json", Pattern.compile("(?s)\"\\w+\"\\s*:"), Alert.RISK_LOW, Alert.CONFIDENCE_MEDIUM, "VS Code settings.json Disclosure"));
            probes.add(new Sig("60525/config", d + ".npmrc", Pattern.compile("(?i)(registry=|//[^\\s]+:_authToken)"), Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH, ".npmrc Disclosure"));
            probes.add(new Sig("60525/config", d + "docker-compose.yml", Pattern.compile("(?m)^\\s*(services|version):"), Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM, "docker-compose.yml Disclosure"));
            probes.add(new Sig("60525/config", d + "Dockerfile", Pattern.compile("(?m)^\\s*FROM\\s+"), Alert.RISK_LOW, Alert.CONFIDENCE_MEDIUM, "Dockerfile Disclosure"));
            probes.add(new Sig("60525/config", d + ".terraform/terraform.tfstate", Pattern.compile("(?i)\"(version|resources|backend)\""), Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH, "Terraform State Disclosure"));
            probes.add(new Sig("60525/config", d + ".aws/credentials", Pattern.compile("(?i)(aws_access_key_id|aws_secret_access_key)"), Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH, "AWS Credentials File Disclosure"));
            probes.add(new Sig("60525/config", d + ".netrc", Pattern.compile("(?i)(machine\\s+\\S+|login\\s+\\S+|password\\s+\\S+)"), Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH, ".netrc Disclosure"));
        }
        for (Sig sig : probes) {
            if (isStop()) {
                return;
            }
            HttpMessage msg = get(sig.path());
            if (msg == null || Support.status(msg) != 200) {
                continue;
            }
            String body = Support.body(msg);
            if (sig.pattern().matcher(body).find()
                    && !body.contains("<html")
                    && !matchesRandomPath(
                            msg,
                            other ->
                                    Support.status(other) == 200
                                            && sig.pattern()
                                                    .matcher(Support.body(other))
                                                    .find())) {
                Thresholds.raise(
                        newAlert()
                                .setAlertRef(sig.ref())
                                .setName(sig.name())
                                .setRisk(sig.risk())
                                .setConfidence(sig.confidence())
                                .setDescription(getDescription())
                                .setSolution(getSolution())
                                .setReference(getReference())
                                .setCweId(getCweId())
                                .setWascId(getWascId())
                                .setTags(getAlertTags())
                                .setAttack(sig.path())
                                .setEvidence(RuleSupport.evidenceFor(msg, null, sig.path()))
                                .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                                .setMessage(msg),
                        getAlertThreshold());
            }
        }
    }
}
