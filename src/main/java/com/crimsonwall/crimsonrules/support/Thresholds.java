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

import org.parosproxy.paros.core.scanner.AbstractPlugin;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Plugin;
import org.zaproxy.zap.extension.pscan.PluginPassiveScanner;

/** Applies the alert threshold. A HIGH threshold hides alerts with LOW confidence. */
public final class Thresholds {

    private Thresholds() {}

    static boolean isShown(Plugin.AlertThreshold threshold, int confidence) {
        return threshold != Plugin.AlertThreshold.HIGH || confidence > Alert.CONFIDENCE_LOW;
    }

    public static void raise(AbstractPlugin.AlertBuilder alert, Plugin.AlertThreshold threshold) {
        if (isShown(threshold, alert.build().getConfidence())) {
            alert.raise();
        }
    }

    public static void raise(
            PluginPassiveScanner.AlertBuilder alert, Plugin.AlertThreshold threshold) {
        if (isShown(threshold, alert.build().getConfidence())) {
            alert.raise();
        }
    }
}
