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

import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.AbstractPlugin;
import org.zaproxy.addon.oast.ExtensionOast;
import org.zaproxy.addon.oast.OastPayload;
import org.zaproxy.addon.oast.OastService;

/**
 * Bridges to ZAP's base "oast" add-on for out-of-band (OOB) testing.
 *
 * <p>This class does not depend on any specific OOB provider. It asks the "oast" add-on for the
 * active scan OAST service the user configured in Options. That service can be BOAST, Interactsh,
 * the sibling Crimson OAST add-on or any other provider. All OOB calls fail soft: an unavailable
 * service, a disabled "oast" add-on or any exception never stops a scan rule.
 */
public final class OastSupport {

    private OastSupport() {}

    /** Gets the loaded "oast" add-on extension, or null if it is not loaded. */
    private static ExtensionOast extension() {
        try {
            return Control.getSingleton()
                    .getExtensionLoader()
                    .getExtension(ExtensionOast.class);
        } catch (RuntimeException e) {
            // Control has no singleton yet (for example in a plain unit test).
            return null;
        }
    }

    /** True if an OOB service is active and ready to register alerts. */
    public static boolean available() {
        ExtensionOast ext = extension();
        return ext != null && ext.getActiveScanOastService() != null;
    }

    /** Name of the active OOB service, or null if no OOB service is active. */
    public static String activeServiceName() {
        ExtensionOast ext = extension();
        if (ext == null) {
            return null;
        }
        OastService service = ext.getActiveScanOastService();
        return service == null ? null : service.getName();
    }

    /**
     * Builds the alert, registers it with the active OOB service and returns a bare callback
     * host to embed in an attack payload.
     *
     * <p>ZAP raises the alert later, on its own, if an out-of-band interaction arrives at the
     * returned host. The caller must not raise the alert itself.
     *
     * @param alertBuilder the alert builder, with {@code setMessage(...)} already called
     * @return the bare callback host, or null if OOB is unavailable or registration fails
     */
    public static String newCallbackHost(AbstractPlugin.AlertBuilder alertBuilder) {
        ExtensionOast ext = extension();
        if (ext == null || ext.getActiveScanOastService() == null) {
            return null;
        }
        try {
            OastPayload payload = ext.registerAlertAndGetOastPayload(alertBuilder.build());
            if (payload == null) {
                return null;
            }
            Diagnostics.oastPayloadRequested();
            return payload.getPayload();
        } catch (Exception e) {
            Diagnostics.recordFailure("OOB payload: " + e.getMessage());
            return null;
        }
    }
}
