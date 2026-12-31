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
import com.crimsonwall.crimsonrules.support.Diagnostics;
import com.crimsonwall.crimsonrules.support.ProbeCache;
import com.crimsonwall.crimsonrules.support.RequestBudget;
import com.crimsonwall.crimsonrules.support.RuleSupport;
import com.crimsonwall.crimsonrules.support.Seen;
import com.crimsonwall.crimsonrules.support.Support;
import java.io.IOException;
import java.util.Map;
import java.util.function.Predicate;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.core.scanner.AbstractHostPlugin;
import org.parosproxy.paros.network.HttpMessage;

/** Base class with request/alert helpers for host-level active rules. */
public abstract class AbstractCrimsonHostRule extends AbstractHostPlugin {

    private static final Logger LOGGER = LogManager.getLogger(AbstractCrimsonHostRule.class);

    /** Set only while a control request runs. The budget does not refuse that request. */
    private boolean sendingControl;

    /**
     * True when a finding of this rule means "works without authentication". ZAP cannot send such a
     * probe in forced-user mode.
     */
    protected boolean needsAnonymous() {
        return false;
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
        boolean forced = stripAuth && Anonymous.isForcedUserMode();
        if (forced && needsAnonymous()) {
            // Log one warning for each rule in each scan.
            if (Seen.first("forced|" + getId() + "|" + System.identityHashCode(getParent()))) {
                LOGGER.warn(
                        "Crimson Rules rule {} is skipped. Forced-user mode sends no anonymous"
                                + " request.",
                        getId());
            }
            return null;
        }
        // An answer for the forced user must not serve a later anonymous probe.
        boolean cacheable =
                useCache
                        && !forced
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
        if (!sendingControl && !RequestBudget.tryAcquire(getParent(), host)) {
            LOGGER.debug(
                    "Per-host request budget reached for {}; skipping {} {}",
                    host,
                    method,
                    path);
            return null;
        }
        try {
            Diagnostics.requestSent();
            // In forced-user mode all other probes use the normal send path.
            if (stripAuth && !forced && Anonymous.hasScanUser(getParent(), msg)) {
                Anonymous.send(this, getParent(), msg, null, followRedirects);
            } else {
                sendAndReceive(msg, followRedirects);
            }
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

    /**
     * Guard against sites that answer every path alike. Asks for a random path next to the hit and
     * puts the probed path in place of the random one, as a page that prints its URL does.
     *
     * @return true when that answer also matches, or when no control answer is available
     */
    protected boolean matchesRandomPath(HttpMessage hit, Predicate<HttpMessage> matches) {
        return matchesRandomPath(hit, null, null, null, true, false, matches);
    }

    /**
     * Same guard, with a control that a probe can change. A flaw can open every path below a
     * script, or every path with a special query. The control must not use that part.
     *
     * @param controlPath escaped path with a {@code {random}} mark, or null for a sibling path
     * @param controlQuery escaped query, or null for the query of the hit
     */
    protected boolean matchesRandomPath(
            HttpMessage hit,
            String controlPath,
            String controlQuery,
            Map<String, String> headers,
            boolean stripAuth,
            boolean followRedirects,
            Predicate<HttpMessage> matches) {
        String path = hit.getRequestHeader().getURI().getEscapedPath();
        String query =
                controlQuery != null
                        ? controlQuery
                        : hit.getRequestHeader().getURI().getEscapedQuery();
        String random =
                controlPath == null
                        ? Support.siblingPath(path)
                        : controlPath.replace("{random}", Support.randomString(10));
        boolean get = "GET".equalsIgnoreCase(hit.getRequestHeader().getMethod());
        HttpMessage control;
        // Each hit gets its control, also when the hit used the last request of the budget.
        sendingControl = true;
        try {
            control =
                    doRequest(
                            hit.getRequestHeader().getMethod(),
                            random,
                            query == null ? "" : query,
                            get ? null : hit.getRequestBody().toString(),
                            hit.getRequestHeader().getHeader("Content-Type"),
                            headers,
                            stripAuth,
                            true,
                            false,
                            followRedirects);
        } finally {
            sendingControl = false;
        }
        return control == null || matches.test(withPath(control, random, path));
    }

    static HttpMessage withPath(HttpMessage control, String random, String path) {
        HttpMessage copy = new HttpMessage(control);
        String body = copy.getResponseBody().toString();
        // The random name is one path segment.
        String name = random.substring(random.indexOf("crimson-")).split("/", 2)[0];
        String trimmed = path == null ? "/" : path.replaceAll("/$", "");
        copy.getResponseBody()
                .setBody(
                        body.replace(random, path == null ? "/" : path)
                                .replace(name, trimmed.substring(trimmed.lastIndexOf('/') + 1)));
        return copy;
    }

    protected HttpMessage get(String path) {
        return doRequest("GET", path, "", null, null, null, true, false, false, false, true);
    }

    protected HttpMessage getRaw(String path) {
        return doRequest("GET", path, "", null, null, null, true, true, false, false, true);
    }
}
