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
import java.util.List;
import java.util.regex.Pattern;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/** 60564 - active default-name web shell UI fingerprint probe. */
public class WebShellActiveRule extends AbstractKeyedHostRule {

    private record Sig(String ref, String path, Pattern pattern, String name) {}

    public WebShellActiveRule() {
        super(
                60564,
                "webshellactive",
                Alert.RISK_HIGH,
                Alert.CONFIDENCE_HIGH,
                506,
                13,
                Category.INFO_GATHER,
                "OWASP_2025_A06");
    }

    @Override
    public void scan() {
        HttpMessage control = get("/crimsonrules-missing-" + Support.randomString(10));
        List<Sig> sigs = new ArrayList<>();
        sigs.add(new Sig("60564/p0wny", "/shell.php", Pattern.compile("(?is)p0wny@shell"), RuleSupport.msg("crimsonrules.webshellname.p0wny")));
        sigs.add(new Sig("60564/p0wny", "/p0wny.php", Pattern.compile("(?is)p0wny@shell"), RuleSupport.msg("crimsonrules.webshellname.p0wny")));
        sigs.add(new Sig("60564/b374k", "/b374k.php", Pattern.compile("(?is)(b374k-shell|b374k\\s+[23]\\.)"), RuleSupport.msg("crimsonrules.webshellname.b374k")));
        sigs.add(new Sig("60564/wso", "/wso.php", Pattern.compile("(?is)(WSO\\s+2\\.|wsoEx\\(|wsoBreadCrumps|Web Shell by oRb)"), RuleSupport.msg("crimsonrules.webshellname.wso")));
        sigs.add(new Sig("60564/wso", "/wso2.php", Pattern.compile("(?is)(WSO\\s+2\\.|wsoEx\\(|wsoBreadCrumps|Web Shell by oRb)"), RuleSupport.msg("crimsonrules.webshellname.wso")));
        sigs.add(new Sig("60564/c99", "/c99.php", Pattern.compile("(?is)c99shell"), RuleSupport.msg("crimsonrules.webshellname.c99")));
        sigs.add(new Sig("60564/r57", "/r57.php", Pattern.compile("(?is)r57shell"), RuleSupport.msg("crimsonrules.webshellname.r57")));
        sigs.add(new Sig("60564/jspspy", "/JspSpy.jsp", Pattern.compile("(?is)(JspSpy\\s+Codz|JspSpy\\s+Ver:|JspSpyPwd)"), RuleSupport.msg("crimsonrules.webshellname.jspspy")));
        sigs.add(new Sig("60564/jspspy", "/jspspy.jsp", Pattern.compile("(?is)(JspSpy\\s+Codz|JspSpy\\s+Ver:|JspSpyPwd)"), RuleSupport.msg("crimsonrules.webshellname.jspspy")));
        sigs.add(new Sig("60564/generic", "/cmd.jsp", Pattern.compile("(?is)(Runtime\\.getRuntime\\(\\)\\.exec|ProcessBuilder).{0,200}request\\.getParameter"), RuleSupport.msg("crimsonrules.webshellname.jsp-command")));
        sigs.add(new Sig("60564/generic", "/cmd.aspx", Pattern.compile("(?is)(Request\\[|Request\\.Form).{0,200}(Process|cmd\\.exe)"), RuleSupport.msg("crimsonrules.webshellname.aspx-command")));
        boolean low = Support.level(getAttackStrength()) == 0;
        for (Sig sig : sigs) {
            if (isStop()) return;
            // LOW strength asks only for the common PHP shell names.
            if (low && !sig.path().endsWith(".php")) continue;
            HttpMessage msg = get(sig.path());
            if (msg == null || Support.status(msg) != 200) continue;
            String text = Support.fullResponse(msg);
            if (isSoft404(control, msg)) continue;
            if (sig.pattern().matcher(text).find()) {
                Thresholds.raise(
                        newAlert()
                                .setAlertRef(sig.ref())
                                .setName(sig.name())
                                .setRisk(Alert.RISK_HIGH)
                                .setConfidence(Alert.CONFIDENCE_HIGH)
                                .setDescription(getDescription())
                                .setSolution(getSolution())
                                .setReference(getReference())
                                .setCweId(getCweId())
                                .setWascId(getWascId())
                                .setTags(getAlertTags())
                                .setAttack(sig.path())
                                .setEvidence(RuleSupport.evidenceFor(msg, null, sig.name()))
                                .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                                .setMessage(msg),
                        getAlertThreshold());
            }
        }
    }

    private static boolean isSoft404(HttpMessage control, HttpMessage candidate) {
        if (control == null || candidate == null) return false;
        if (Support.status(control) != Support.status(candidate)) return false;
        String cb = Support.compact(Support.body(control));
        String cb2 = Support.compact(Support.body(candidate));
        if (cb.isEmpty() || cb2.isEmpty()) return false;
        if (cb.equals(cb2)) return true;
        int max = Math.max(cb.length(), cb2.length());
        return Math.abs(cb.length() - cb2.length()) / (double) max <= 0.10;
    }
}
