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
import com.crimsonwall.crimsonrules.support.Support;
import com.crimsonwall.crimsonrules.support.XmlSupport;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.AbstractAppPlugin;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Detects endpoints that change behaviour when a request is converted to XML, revealing XML parser
 * attack surface that ZAP's XXE rule only tests when the original request is already XML.
 */
public class XmlInputHandlingScanRule extends AbstractAppPlugin {

    private static final Logger LOGGER = LogManager.getLogger(XmlInputHandlingScanRule.class);
    private static final String PREFIX = "crimsonrules.xml.";
    private static final int PLUGIN_ID = 60509;

    @Override
    public int getId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return Constant.messages.getString(PREFIX + "name");
    }

    @Override
    public String getDescription() {
        return Constant.messages.getString(PREFIX + "desc");
    }

    @Override
    public String getSolution() {
        return Constant.messages.getString(PREFIX + "soln");
    }

    @Override
    public String getReference() {
        return Constant.messages.getString(PREFIX + "refs");
    }

    @Override
    public int getCategory() {
        return Category.INFO_GATHER;
    }

    @Override
    public int getRisk() {
        return Alert.RISK_INFO;
    }

    @Override
    public int getCweId() {
        return 611;
    }

    @Override
    public int getWascId() {
        return 43;
    }

    @Override
    public Map<String, String> getAlertTags() {
        return Map.of("OWASP_2025_A05", "");
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                newAlert()
                        .setConfidence(Alert.CONFIDENCE_MEDIUM)
                        .setAttack("Content-Type: application/xml")
                        .setEvidence("Response status/content-type changed only for XML")
                        .build());
    }

    @Override
    public void scan() {
        HttpMessage base = getBaseMsg();
        if (base == null) {
            return;
        }
        if (base.getRequestBody().length() == 0) {
            return;
        }
        String baseContentType = Support.requestContentType(base);
        if (XmlSupport.isAlreadyXml(baseContentType)) {
            return;
        }
        String baselineFingerprint = XmlSupport.fingerprint(base);

        HttpMessage xml = getNewMsg();
        xml.getRequestHeader().setHeader(HttpHeader.CONTENT_TYPE, "application/xml");
        if (!send(xml)) {
            return;
        }
        String xmlFingerprint = XmlSupport.fingerprint(xml);
        if (baselineFingerprint.equals(xmlFingerprint)) {
            return;
        }
        HttpMessage bogus = getNewMsg();
        bogus.getRequestHeader().setHeader(HttpHeader.CONTENT_TYPE, "application/zml");
        if (!send(bogus)) {
            return;
        }
        String bogusFingerprint = XmlSupport.fingerprint(bogus);
        if (XmlSupport.isXmlHandled(
                baselineFingerprint, xmlFingerprint, bogusFingerprint)) {
            Thresholds.raise(
                    newAlert()
                            .setConfidence(Alert.CONFIDENCE_MEDIUM)
                            .setAttack("Content-Type: application/xml")
                            .setEvidence(
                                    Constant.messages.getString(
                                            PREFIX + "evidence",
                                            Support.status(xml),
                                            Support.contentType(xml)))
                            .setOtherInfo(
                                    Constant.messages.getString(
                                            PREFIX + "otherinfo",
                                            baselineFingerprint,
                                            xmlFingerprint,
                                            bogusFingerprint))
                            .setMessage(xml),
                    getAlertThreshold());
        }
    }

    private boolean send(HttpMessage msg) {
        try {
            sendAndReceive(msg);
            return true;
        } catch (IOException | RuntimeException e) {
            LOGGER.debug(
                    "XML Content-Type probe failed for {}: {}",
                    msg.getRequestHeader().getURI(),
                    e.getMessage());
            return false;
        }
    }
}
