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

import com.crimsonwall.crimsonrules.support.Anonymous;
import com.crimsonwall.crimsonrules.support.IisFormsAuthSupport;
import com.crimsonwall.crimsonrules.support.RequestBudget;
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Seen;
import com.crimsonwall.crimsonrules.support.Thresholds;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpMessage;

/**
 * 60578 - Safe, read-only detector for CVE-2026-105519 (Microsoft IIS path-equivalence / ASP.NET
 * Forms authentication bypass). It checks whether a crafted GET returns protected {@code
 * web.config} content that a direct GET does not. It never sends a ViewState or RCE payload.
 */
public class IisFormsAuthBypassScanRule extends AbstractKeyedHostRule {

    private static final Logger LOGGER = LogManager.getLogger(IisFormsAuthBypassScanRule.class);

    public IisFormsAuthBypassScanRule() {
        super(
                60578,
                "iisforms",
                Alert.RISK_HIGH,
                Alert.CONFIDENCE_HIGH,
                41,
                13,
                Category.INFO_GATHER,
                "OWASP_2025_A01",
                "CVE-2026-105519");
    }

    // A finding means that the access works without authentication.
    @Override
    protected boolean needsAnonymous() {
        return true;
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        if (Anonymous.isForcedUserMode()) {
            if (Seen.first("forced|" + getId() + "|" + System.identityHashCode(getParent()))) {
                LOGGER.warn(
                        "Crimson Rules rule {} is skipped. Forced-user mode sends no anonymous"
                                + " request.",
                        getId());
            }
            return;
        }
        String host = host(base);
        if (!RequestBudget.tryAcquire(getParent(), host)) {
            return;
        }
        String nonce = IisFormsAuthSupport.newNonce();
        HttpMessage control = sendProbe(
                base,
                IisFormsAuthSupport.controlPath(),
                IisFormsAuthSupport.controlQuery(nonce));
        if (control == null) {
            return;
        }
        if (IisFormsAuthSupport.inspectResponse(control).matched()) {
            // The direct request already returns web.config; this is not a bypass.
            return;
        }
        if (isStop()) {
            return;
        }
        if (!RequestBudget.tryAcquire(getParent(), host)) {
            return;
        }
        HttpMessage attack = sendProbe(
                base,
                IisFormsAuthSupport.attackPath(),
                IisFormsAuthSupport.attackQuery(nonce));
        if (attack == null) {
            return;
        }
        IisFormsAuthSupport.Finding finding = IisFormsAuthSupport.evaluate(control, attack);
        if (!finding.vulnerable()) {
            return;
        }
        String machineKey = RuleSupport.msg(
                messageKey() + (finding.machineKeyPresent() ? "machineKey.yes" : "machineKey.no"));
        String otherInfo = RuleSupport.msg(
                messageKey() + "otherinfo",
                finding.controlStatus(),
                finding.attackStatus(),
                machineKey,
                // ZAP encodes backslashes when it stores a request. Keep the sent line here.
                "GET " + IisFormsAuthSupport.attackTarget(nonce) + " HTTP/1.1");
        Thresholds.raise(
                newAlert()
                        .setAlertRef(getId() + "/web.config")
                        .setName(getName())
                        .setRisk(Alert.RISK_HIGH)
                        .setConfidence(finding.confidence())
                        .setDescription(getDescription())
                        .setSolution(getSolution())
                        .setReference(getReference())
                        .setCweId(getCweId())
                        .setWascId(getWascId())
                        .setTags(getAlertTags())
                        .setAttack(IisFormsAuthSupport.attackTarget(nonce))
                        .setEvidence(finding.marker())
                        .setOtherInfo(otherInfo)
                        .setMessage(IisFormsAuthSupport.sanitizeForAlert(attack)),
                getAlertThreshold());
    }

    /** Sends one anonymous GET probe. Tests can override this to avoid network access. */
    protected HttpMessage sendProbe(HttpMessage base, String rawPath, String rawQuery) {
        HttpMessage msg = getNewMsg();
        try {
            IisFormsAuthSupport.configureRequest(msg, rawPath, rawQuery);
            IisFormsAuthSupport.send(this, getParent(), msg);
            return msg;
        } catch (Exception e) {
            LOGGER.debug("CVE-2026-105519 probe failed for {}: {}", rawPath, e.getMessage());
            return null;
        }
    }

    private static String host(HttpMessage base) {
        try {
            return base.getRequestHeader().getHostName();
        } catch (RuntimeException e) {
            return "";
        }
    }
}
