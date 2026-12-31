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
import com.crimsonwall.crimsonrules.support.Anonymous;
import com.crimsonwall.crimsonrules.support.IdorSupport;
import com.crimsonwall.crimsonrules.support.JwtSupport;
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Seen;
import com.crimsonwall.crimsonrules.support.Support;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.users.ExtensionUserManagement;
import org.zaproxy.zap.users.User;

/** 60568 - conservative object-reference boundary probe (numeric IDs, GET only). */
public class IdorRule extends AbstractKeyedParamRule {

    private static final int PLUGIN = 60568;
    private static final Logger LOGGER = LogManager.getLogger(IdorRule.class);
    private static final Pattern ID_PARAM = Pattern.compile("(?i)(id|uid|user|account|order|doc|file|profile|item|record|object)");

    public IdorRule() {
        super(
                60568,
                "idor",
                Alert.RISK_MEDIUM,
                Alert.CONFIDENCE_LOW,
                639,
                2,
                Category.MISC,
                "OWASP_2025_A01");
    }

    @Override
    public void scan(HttpMessage msg, String param, String value) {
        if (Support.level(getAttackStrength()) < 2) return;
        if (!"GET".equalsIgnoreCase(getBaseMsg().getRequestHeader().getMethod())) return;
        if (value == null || !ID_PARAM.matcher(param).find()) return;
        String baseBody = Support.compact(Support.body(getBaseMsg()));
        if (baseBody.isEmpty()) return;
        if (checkOtherContextUsers(msg, param, value, baseBody)) {
            return;
        }
        if (value.matches("\\d{1,12}")) {
            long id;
            try {
                id = Long.parseLong(value);
            } catch (NumberFormatException e) {
                return;
            }
            for (long delta : new long[] {1, -1}) {
                if (isStop()) return;
                long candidate = id + delta;
                if (candidate <= 0) continue;
                if (probeCandidate(param, Long.toString(candidate), "60568/id-boundary",
                        "different 200 response for adjacent object id", baseBody)) {
                    return;
                }
            }
            return;
        }
        if (IdorSupport.isUuid(value)) {
            String candidate = IdorSupport.tamperUuid(value);
            probeCandidate(param, candidate, "60568/uuid-boundary",
                    "different 200 response for tampered UUID object id", baseBody);
            return;
        }
        if (IdorSupport.isOpaqueId(value)) {
            String candidate = IdorSupport.tamperOpaque(value);
            if (candidate != null) {
                probeCandidate(param, candidate, "60568/opaque-id-boundary",
                        "different 200 response for tampered opaque object id", baseBody);
            }
        }
    }

    /**
     * When the active scan runs in a context with two or more configured authenticated users,
     * replay the same GET as each already-authenticated user. The owner of the recorded request is
     * not known for sure. So the alert needs two different identities with the same content.
     * Read-only and skips users without an authenticated session; no login requests are
     * triggered.
     */
    private boolean checkOtherContextUsers(
            HttpMessage msg, String param, String value, String baseBody) {
        if (getParent() == null || getParent().getContext() == null) {
            return false;
        }
        String key;
        try {
            key = msg.getRequestHeader().getURI() + "|" + param + "=" + value;
        } catch (Exception e) {
            return false;
        }
        if (!Seen.first(PLUGIN + "|" + System.identityHashCode(getParent()) + "|" + key)) {
            return false;
        }
        List<User> users = contextUsers();
        if (users == null || users.size() < 2) {
            return false;
        }
        // A page that needs no login is the same for all users. That is not a finding.
        if (Anonymous.isForcedUserMode()) {
            if (Seen.first("forced|" + PLUGIN + "|" + System.identityHashCode(getParent()))) {
                LOGGER.warn(
                        "CrimsonRules IDOR skips the cross-user check. Forced-user mode is on.");
            }
            return false;
        }
        HttpMessage anonymous = withoutCredentials();
        try {
            sendAs(null, anonymous);
        } catch (Exception e) {
            return false;
        }
        if (Support.status(anonymous) == 200
                && sameContent(baseBody, Support.compact(Support.body(anonymous)))) {
            return false;
        }
        User scanUser = getParent().getHttpSender() == null
                ? null
                : getParent().getHttpSender().getUser(msg);
        Set<String> identities = new HashSet<>();
        HttpMessage evidenceMessage = null;
        for (User user : users) {
            if (user == null || user.getAuthenticatedSession() == null) {
                continue;
            }
            HttpMessage candidate = withoutCredentials();
            try {
                user.processMessageToMatchAuthenticatedSession(candidate);
                // The normal send path would put the session of the scan user back.
                sendAs(user, candidate);
            } catch (Exception e) {
                continue;
            }
            if (Support.status(candidate) != 200) {
                continue;
            }
            String body = Support.compact(Support.body(candidate));
            if (JwtSupport.looksLikeAuthError(body) || !sameContent(baseBody, body)) {
                continue;
            }
            // Two users with one session are one identity.
            if (identities.add(identityOf(user, candidate))
                    && (evidenceMessage == null
                            || scanUser == null
                            || user.getId() != scanUser.getId())) {
                evidenceMessage = candidate;
            }
        }
        if (identities.size() < 2) {
            return false;
        }
        Thresholds.raise(
                newAlert()
                        .setAlertRef("60568/other-user-object")
                        .setName(RuleSupport.msg(messageKey() + "otheruser.name"))
                        .setRisk(Alert.RISK_HIGH)
                        .setConfidence(Alert.CONFIDENCE_MEDIUM)
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setParam(param)
                        .setAttack(
                                "Replayed GET for the same object as an alternate configured context user")
                        .setEvidence(
                                "Object returned an equivalent HTTP 200 response for two different"
                                        + " authenticated context users")
                        .setOtherInfo(RuleSupport.msg(messageKey() + "otheruser.otherinfo"))
                        .setMessage(evidenceMessage),
                getAlertThreshold());
        return true;
    }

    // Reads the users of the scan context. A test can replace this method.
    protected List<User> contextUsers() {
        try {
            ExtensionUserManagement ext =
                    Control.getSingleton()
                            .getExtensionLoader()
                            .getExtension(ExtensionUserManagement.class);
            return ext == null
                    ? null
                    : ext.getContextUserAuthManager(getParent().getContext().getId()).getUsers();
        } catch (Exception e) {
            return null;
        }
    }

    // Sends with only the session of the given user. A null user sends no session.
    protected void sendAs(User user, HttpMessage msg) throws java.io.IOException {
        Anonymous.send(this, getParent(), msg, user, false);
    }

    // A copy of the base message without credential headers.
    private HttpMessage withoutCredentials() {
        HttpMessage msg = getNewMsg();
        msg.getRequestHeader().setHeader(HttpHeader.AUTHORIZATION, null);
        msg.getRequestHeader().setHeader(HttpHeader.COOKIE, null);
        msg.getRequestHeader().setHeader("Proxy-Authorization", null);
        return msg;
    }

    // The credentials that went out. Some sessions are not visible in the headers.
    private static String identityOf(User user, HttpMessage sent) {
        String credentials =
                header(sent, HttpHeader.AUTHORIZATION) + "\n" + header(sent, HttpHeader.COOKIE);
        return credentials.isBlank() ? "user:" + user.getId() : credentials;
    }

    // Compares the words of two pages. The length alone says nothing about the content.
    static boolean sameContent(String first, String second) {
        java.util.Set<String> a = new java.util.HashSet<>(java.util.Arrays.asList(first.split("\\W+")));
        java.util.Set<String> b = new java.util.HashSet<>(java.util.Arrays.asList(second.split("\\W+")));
        java.util.Set<String> common = new java.util.HashSet<>(a);
        common.retainAll(b);
        java.util.Set<String> all = new java.util.HashSet<>(a);
        all.addAll(b);
        return !all.isEmpty() && common.size() / (double) all.size() >= 0.9;
    }

    private static String header(HttpMessage msg, String name) {
        String value = msg.getRequestHeader().getHeader(name);
        return value == null ? "" : value;
    }

    private boolean probeCandidate(
            String param, String candidate, String ref, String evidence, String baseBody) {
        if (isStop()) return false;
        HttpMessage attack = sendParam(param, candidate);
        if (attack == null || Support.status(attack) != 200) return false;
        String body = Support.compact(Support.body(attack));
        String lower = body.toLowerCase(java.util.Locale.ROOT);
        if (lower.contains("error") || lower.contains("not found") || lower.contains("denied")) {
            return false;
        }
        int max = Math.max(1, Math.max(baseBody.length(), body.length()));
        if (!body.equals(baseBody)
                && Math.abs(baseBody.length() - body.length()) / (double) max >= 0.30) {
            Thresholds.raise(
                    newAlert()
                            .setAlertRef(ref)
                            .setName(RuleSupport.msg(messageKey() + "alert.name"))
                            .setRisk(Alert.RISK_MEDIUM)
                            .setConfidence(Alert.CONFIDENCE_LOW)
                            .setDescription(getDescription())
                            .setSolution(getSolution())
                            .setReference(getReference())
                            .setCweId(getCweId())
                            .setWascId(getWascId())
                            .setTags(getAlertTags())
                            .setParam(param)
                            .setAttack(param + "=" + candidate)
                            .setEvidence(evidence)
                            .setOtherInfo(RuleSupport.msg(messageKey() + "otherinfo"))
                            .setMessage(attack),
                    getAlertThreshold());
            return true;
        }
        return false;
    }
}
