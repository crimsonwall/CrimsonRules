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
import java.util.Locale;
import java.util.regex.Pattern;
import net.htmlparser.jericho.Source;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.pscan.PluginPassiveScanner;

/** 60602 - passive web shell source-code exposure patterns. */
public class WebShellSourcePassiveRule extends PluginPassiveScanner {

    public static final int PLUGIN_ID = 60602;

    private static final String[][] PATTERNS = {
        {"60602/php-oneliner", "(?i)@?(?:eval|assert)\\s*\\(\\s*\\$_(?:POST|GET|REQUEST|COOKIE)"},
        {"60602/php-eval", "(?i)(?:exec|system|passthru|shell_exec|popen|proc_open|eval|assert|base64_decode)\\s*\\(\\s*\\$_(?:GET|POST|REQUEST|COOKIE)"},
        {"60602/php-eval", "(?is)preg_replace\\s*\\(\\s*['\"]/[^'\"\\r\\n]{0,200}/e['\"]|create_function\\s*\\(|call_user_func\\s*\\(\\s*\\$_"},
        {"60602/php-eval", "(?is)(?:php_uname\\s*\\(\\s*\\).{0,200}(?:exec|system)|ini_restore\\s*\\(\\s*['\"]disable_functions)"},
        {"60602/jsp-exec", "(?is)Runtime\\.getRuntime\\(\\)\\.exec\\s*\\(.{0,200}(?:request\\.getParameter|request\\.getHeader)"},
        {"60602/jsp-exec", "(?is)(?:defineClass|ClassLoader).{0,200}(?:request\\.getParameter|request\\.getInputStream)|javax\\.crypto\\.Cipher.{0,200}request\\.getParameter"},
        {"60602/aspx-eval", "(?is)(?:eval\\s+request\\s*\\(|WScript\\.Shell|Server\\.CreateObject\\s*\\(\\s*['\"]WScript\\.Shell)"},
        {"60602/aspx-eval", "(?is)(?:RijndaelManaged|AesCryptoServiceProvider).{0,300}(?:Request\\[|Request\\.Form).{0,300}CreateDecryptor|Assembly\\.Load.{0,200}FromBase64String.{0,200}Request"},
        {"60602/obfuscated-chain", "(?is)b374k-shell|p0wny@shell|c99shell|wsoEx\\(|FilesMan"}
    };
    private static final Pattern ONE_LINER =
            Pattern.compile("(?is)@?(?:eval|assert)\\s*\\(\\s*\\$_(?:POST|GET|REQUEST|COOKIE)");
    private static final List<Pattern> COMPILED = new ArrayList<>();

    static {
        for (String[] p : PATTERNS) COMPILED.add(Pattern.compile(p[1], Pattern.CASE_INSENSITIVE | Pattern.DOTALL));
    }

    @Override
    public int getPluginId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return RuleSupport.msg("crimsonrules.webshellsource.name");
    }

    @Override
    public void scanHttpRequestSend(HttpMessage msg, int id) {}

    @Override
    public void scanHttpResponseReceive(HttpMessage msg, int id, Source source) {
        if (msg == null || msg.getResponseBody() == null) return;
        String body = Support.body(msg);
        if (body.isEmpty() || body.length() > 2_000_000) return;
        String path;
        String ct;
        try {
            path = msg.getRequestHeader().getURI().getPath();
            ct = Support.contentType(msg);
        } catch (Exception e) {
            path = "";
            ct = "";
        }
        String lowerPath = path == null ? "" : path.toLowerCase(Locale.ROOT);
        boolean scriptExt = lowerPath.matches(".*\\.(php\\d*|phtml|jsp|jspx|asp|aspx|ashx|asmx)(\\.bak|\\.old|\\.txt)?$");
        boolean codeType = ct.contains("text/plain") || ct.contains("octet-stream") || ct.contains("httpd-php");
        if (!scriptExt && !codeType) return;
        List<String> hits = new ArrayList<>();
        String firstRef = null;
        for (int i = 0; i < PATTERNS.length; i++) {
            if (COMPILED.get(i).matcher(body).find()) {
                hits.add(PATTERNS[i][0]);
                if (firstRef == null) firstRef = PATTERNS[i][0];
            }
        }
        boolean strong = (scriptExt || codeType) && hits.size() >= 2;
        boolean oneLiner = (scriptExt || codeType) && ONE_LINER.matcher(body).find();
        if (hits.isEmpty() || (!strong && !oneLiner)) return;
        Thresholds.raise(
                newAlert()
                        .setAlertRef(firstRef)
                        .setName(RuleSupport.msg("crimsonrules.webshellsource.alert.name"))
                        .setRisk(scriptExt ? Alert.RISK_HIGH : Alert.RISK_MEDIUM)
                        .setConfidence(
                                oneLiner || (strong && scriptExt)
                                        ? Alert.CONFIDENCE_HIGH
                                        : Alert.CONFIDENCE_MEDIUM)
                        .setDescription(Constant.messages.getString("crimsonrules.webshellsource.desc"))
                        .setSolution(Constant.messages.getString("crimsonrules.webshellsource.soln"))
                        .setReference(Constant.messages.getString("crimsonrules.webshellsource.refs"))
                        .setCweId(506)
                        .setWascId(20)
                        .setEvidence(StringsJoin(hits))
                        .setOtherInfo(Constant.messages.getString("crimsonrules.webshellsource.otherinfo"))
                        .setMessage(msg),
                getAlertThreshold());
    }

    private static String StringsJoin(List<String> hits) {
        StringBuilder sb = new StringBuilder();
        for (String h : hits) {
            if (sb.length() > 0) sb.append(",");
            sb.append(h);
        }
        return sb.toString();
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setName(RuleSupport.msg("crimsonrules.webshellname.source-pattern"))
                        .setRisk(Alert.RISK_HIGH)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setEvidence("60602/php-oneliner")
                        .build());
    }
}
