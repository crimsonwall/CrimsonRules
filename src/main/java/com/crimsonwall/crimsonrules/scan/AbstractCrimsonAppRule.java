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
import com.crimsonwall.crimsonrules.support.RuleSupport;
import java.io.IOException;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.core.scanner.AbstractAppPlugin;
import org.parosproxy.paros.network.HttpMessage;

/** Base class with request helpers for application-level active rules. */
public abstract class AbstractCrimsonAppRule extends AbstractAppPlugin {

    private static final Logger LOGGER = LogManager.getLogger(AbstractCrimsonAppRule.class);

    protected HttpMessage doRequest(
            String method,
            String path,
            String query,
            String body,
            String contentType,
            Map<String, String> headers,
            boolean stripAuth,
            boolean escapedPath,
            boolean relative,
            boolean followRedirects) {
        HttpMessage msg = getNewMsg();
        RuleSupport.prepare(
                getBaseMsg(),
                msg,
                method,
                path,
                query,
                body,
                contentType,
                headers,
                stripAuth,
                escapedPath,
                relative);
        try {
            if (stripAuth && Anonymous.isForcedUserMode()) {
                // A probe that claims "no authentication" cannot be sent in this mode.
                return null;
            }
            if (stripAuth && Anonymous.hasScanUser(getParent(), msg)) {
                Anonymous.send(msg, null, followRedirects);
            } else {
                sendAndReceive(msg, followRedirects);
            }
            return msg;
        } catch (IOException | RuntimeException e) {
            LOGGER.debug("Probe failed: {}", e.getMessage());
            return null;
        }
    }
}
