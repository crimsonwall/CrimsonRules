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

import com.crimsonwall.crimsonrules.support.Diagnostics;
import com.crimsonwall.crimsonrules.support.ProbeCache;
import com.crimsonwall.crimsonrules.support.RequestBudget;
import com.crimsonwall.crimsonrules.support.RuleSupport;
import java.io.IOException;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.core.scanner.AbstractHostPlugin;
import org.parosproxy.paros.network.HttpMessage;

/** Base class with request/alert helpers for host-level active rules. */
public abstract class AbstractCrimsonHostRule extends AbstractHostPlugin {

    private static final Logger LOGGER = LogManager.getLogger(AbstractCrimsonHostRule.class);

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
        return doRequest(
                method,
                path,
                query,
                body,
                contentType,
                headers,
                stripAuth,
                escapedPath,
                relative,
                followRedirects,
                false);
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
            boolean followRedirects,
            boolean useCache) {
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
        boolean cacheable =
                useCache
                        && (headers == null || headers.isEmpty())
                        && (body == null || body.isEmpty())
                        && "GET".equalsIgnoreCase(msg.getRequestHeader().getMethod());
        String key = cacheable ? ProbeCache.key(msg) : null;
        if (cacheable) {
            HttpMessage cached = ProbeCache.get(key);
            if (cached != null) {
                return cached;
            }
        }
        String host;
        try {
            host = msg.getRequestHeader().getHostName();
        } catch (Exception e) {
            host = "";
        }
        if (!RequestBudget.tryAcquire(host)) {
            LOGGER.debug(
                    "Per-host request budget reached for {}; skipping {} {}",
                    host,
                    method,
                    path);
            return null;
        }
        try {
            Diagnostics.requestSent();
            sendAndReceive(msg, followRedirects);
            if (cacheable) {
                ProbeCache.put(key, msg);
            }
            return msg;
        } catch (IOException | RuntimeException e) {
            Diagnostics.requestFailed();
            Diagnostics.recordFailure(
                    host + " " + method + " " + path + ": " + e.getMessage());
            LOGGER.debug(
                    "Probe failed for {} {}: {}",
                    method,
                    path,
                    e.getMessage());
            return null;
        }
    }

    protected HttpMessage get(String path) {
        return doRequest("GET", path, "", null, null, null, true, false, false, false, true);
    }

    protected HttpMessage getRaw(String path) {
        return doRequest("GET", path, "", null, null, null, true, true, false, false, true);
    }
}
