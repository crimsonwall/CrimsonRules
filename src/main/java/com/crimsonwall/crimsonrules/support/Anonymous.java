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
package com.crimsonwall.crimsonrules.support;

import java.io.IOException;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.HostProcess;
import org.parosproxy.paros.core.scanner.AbstractPlugin;
import org.parosproxy.paros.core.scanner.ScannerParam;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.extension.forceduser.ExtensionForcedUser;
import org.zaproxy.zap.users.User;

/**
 * Sends a request without the scan user. ZAP adds the session of the scan user to each message
 * just before it sends it, so removed cookies come back on the normal send path.
 */
public final class Anonymous {

    private Anonymous() {}

    /** True when forced-user mode is on. No sender can then be anonymous. */
    public static boolean isForcedUserMode() {
        try {
            ExtensionForcedUser extension =
                    Control.getSingleton()
                            .getExtensionLoader()
                            .getExtension(ExtensionForcedUser.class);
            return extension != null && extension.isForcedUserModeEnabled();
        } catch (RuntimeException e) {
            // There is no ZAP instance, for example in a unit test.
            return false;
        }
    }

    /** True when the scan adds a user session to its messages. */
    public static boolean hasScanUser(HostProcess parent, HttpMessage msg) {
        if (parent == null) {
            return false;
        }
        HttpSender sender = parent.getHttpSender();
        return sender != null && sender.getUser(msg) != null;
    }

    /**
     * Sends with an own sender. A null user means no session at all. The own sender skips the plugin
     * send path. So this method applies the scan delay and the plugin ID header. It also reports the
     * message to the scan. ZAP gives no access to the scanner hooks here.
     */
    public static void send(
            AbstractPlugin plugin,
            HostProcess parent,
            HttpMessage msg,
            User user,
            boolean followRedirects)
            throws IOException {
        applyScanSettings(plugin, parent, msg);
        HttpSender sender = new HttpSender(HttpSender.ACTIVE_SCANNER_INITIATOR);
        if (user == null) {
            sender.setUseCookies(false);
        }
        sender.setUser(user);
        msg.setRequestingUser(user);
        sender.sendAndReceive(msg, followRedirects);
        if (parent != null) {
            // This updates the request count and the progress view.
            parent.notifyNewMessage(plugin, msg);
        }
    }

    // Applies the request delay and the plugin ID header of the scan.
    // ZAP marks the delay getter for removal. ZAP gives no other way to read the value.
    @SuppressWarnings("removal")
    private static void applyScanSettings(AbstractPlugin plugin, HostProcess parent, HttpMessage msg)
            throws IOException {
        ScannerParam param = parent == null ? null : parent.getScannerParam();
        if (param != null && param.isInjectPluginIdInHeader()) {
            msg.getRequestHeader()
                    .setHeader(HttpHeader.X_ZAP_SCAN_ID, Integer.toString(plugin.getId()));
        }
        // ZAP copies the scan delay to each plugin.
        int delay = plugin.getDelayInMs();
        if (delay > 0) {
            try {
                Thread.sleep(delay);
            } catch (InterruptedException e) {
                // The scan stops. Do not send the request.
                Thread.currentThread().interrupt();
                throw new IOException("Scan delay interrupted", e);
            }
        }
    }
}
