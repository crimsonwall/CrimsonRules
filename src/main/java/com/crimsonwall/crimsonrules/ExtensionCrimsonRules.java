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
package com.crimsonwall.crimsonrules;

import com.crimsonwall.crimsonrules.api.CrimsonRulesApi;
import com.crimsonwall.crimsonrules.config.CrimsonRulesParam;
import com.crimsonwall.crimsonrules.support.Diagnostics;
import com.crimsonwall.crimsonrules.support.ProbeCache;
import com.crimsonwall.crimsonrules.support.RequestBudget;
import com.crimsonwall.crimsonrules.support.RuleCatalog;
import com.crimsonwall.crimsonrules.support.Seen;
import com.crimsonwall.crimsonrules.ui.OptionsCrimsonRulesPanel;
import java.net.URI;
import java.net.URL;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control.Mode;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.extension.SessionChangedListener;
import org.parosproxy.paros.model.Session;

/**
 * Main extension entry point for CrimsonRules.
 *
 * <p>The active/passive scan rules are registered through the add-on manifest; this extension
 * exposes metadata, opt-in configuration and the {@code crimsonrules} API.
 */
public final class ExtensionCrimsonRules extends ExtensionAdaptor {

    private static final Logger LOGGER = LogManager.getLogger(ExtensionCrimsonRules.class);

    public static final String NAME = "ExtensionCrimsonRules";
    public static final String PREFIX = "crimsonrules";

    private volatile CrimsonRulesParam param;

    public ExtensionCrimsonRules() {
        super(NAME);
        setI18nPrefix(PREFIX);
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);
        param = new CrimsonRulesParam();
        extensionHook.addOptionsParamSet(param);
        extensionHook.addApiImplementor(new CrimsonRulesApi(this));
        if (hasView()) {
            extensionHook.getHookView().addOptionPanel(new OptionsCrimsonRulesPanel());
        }
        extensionHook.addSessionListener(
                new SessionChangedListener() {
                    @Override
                    public void sessionChanged(Session session) {
                        ProbeCache.clear();
                        RequestBudget.clear();
                        Seen.clear();
                        Diagnostics.reset();
                    }

                    @Override
                    public void sessionAboutToChange(Session session) {
                        ProbeCache.clear();
                        RequestBudget.clear();
                        Seen.clear();
                        Diagnostics.reset();
                    }

                    @Override
                    public void sessionScopeChanged(Session session) {}

                    @Override
                    public void sessionModeChanged(Mode mode) {}
                });
        LOGGER.info(
                "Crimson Rules hooked successfully with {} active/passive scan rules",
                RuleCatalog.RULES.size());
    }

    public CrimsonRulesParam getParam() {
        return param;
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        ProbeCache.clear();
        RequestBudget.clear();
                        Seen.clear();
        param = null;
        super.unload();
    }

    @Override
    public String getAuthor() {
        return "Renico Koen / crimsonwall.com";
    }

    @Override
    public String getDescription() {
        return getMessages().getString("crimsonrules.desc");
    }

    @Override
    public URL getURL() {
        try {
            return URI.create("https://github.com/crimsonwall/crimsonrules").toURL();
        } catch (Exception e) {
            return null;
        }
    }
}
