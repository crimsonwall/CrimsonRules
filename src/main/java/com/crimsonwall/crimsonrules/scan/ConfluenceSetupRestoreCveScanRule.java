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

/** Data-driven active rule: ConfluenceSetupRestoreCveScanRule. */
public class ConfluenceSetupRestoreCveScanRule extends AbstractJsonHostRule {
    public ConfluenceSetupRestoreCveScanRule() {
        super(60541, "confluencesetup");
    }

    // A finding means that the access works without authentication.
    @Override
    protected boolean needsAnonymous() {
        return true;
    }
}
