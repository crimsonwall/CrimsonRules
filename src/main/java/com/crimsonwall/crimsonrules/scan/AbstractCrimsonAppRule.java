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
import com.crimsonwall.crimsonrules.support.Seen;
import java.io.IOException;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.core.scanner.AbstractAppPlugin;
import org.parosproxy.paros.network.HttpMessage;

/** Base class with request helpers for application-level active rules. */
public abstract class AbstractCrimsonAppRule extends AbstractAppPlugin {

    private static final Logger LOGGER = LogManager.getLogger(AbstractCrimsonAppRule.class);

    /**
     * Sends a message with exactly the credentials that it holds. ZAP does not add the session of
     * the scan user. Returns false when forced-user mode makes that impossible.
     */
    protected boolean sendExact(HttpMessage msg, boolean followRedirects) throws IOException {
        if (Anonymous.isForcedUserMode()) {
            return false;
        }
        if (Anonymous.hasScanUser(getParent(), msg)) {
            Anonymous.send(this, getParent(), msg, null, followRedirects);
        } else {
            sendAndReceive(msg, followRedirects);
        }
        return true;
    }

    /** Logs one warning for each rule in each scan when forced-user mode stops a check. */
    protected void warnForcedUserMode() {
        if (Seen.first("forced|" + getId() + "|" + System.identityHashCode(getParent()))) {
            LOGGER.warn(
                    "Crimson Rules rule {} skips a check. Forced-user mode sends no exact request.",
                    getId());
        }
    }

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
            // In forced-user mode the probe uses the normal send path.
            if (!stripAuth || !sendExact(msg, followRedirects)) {
                sendAndReceive(msg, followRedirects);
            }
            return msg;
        } catch (IOException | RuntimeException e) {
            LOGGER.debug("Probe failed: {}", e.getMessage());
            return null;
        }
    }
}
