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

import java.util.List;

/** Static catalogue of the active and passive scan rules shipped by CrimsonRules. */
public final class RuleCatalog {

    public record RuleInfo(int id, String className, String messageKey, String family) {}

    public static final List<RuleInfo> RULES =
            List.of(
                    new RuleInfo(
                            60501,
                            "com.crimsonwall.crimsonrules.scan.HostHeaderInjectionScanRule",
                            "hostheader",
                            "active"),
                    new RuleInfo(
                            60502,
                            "com.crimsonwall.crimsonrules.scan.EsiInjectionScanRule",
                            "esi",
                            "active"),
                    new RuleInfo(
                            60503,
                            "com.crimsonwall.crimsonrules.scan.InputTransformationScanRule",
                            "transform",
                            "active"),
                    new RuleInfo(
                            60504,
                            "com.crimsonwall.crimsonrules.scan.BlindCodeInjectionScanRule",
                            "blindcode",
                            "active"),
                    new RuleInfo(
                            60505,
                            "com.crimsonwall.crimsonrules.scan.StrutsOgnlContentTypeScanRule",
                            "strutsct",
                            "active"),
                    new RuleInfo(
                            60506,
                            "com.crimsonwall.crimsonrules.scan.StrutsNamespaceOgnlScanRule",
                            "strutsns",
                            "active"),
                    new RuleInfo(
                            60507,
                            "com.crimsonwall.crimsonrules.scan.RailsFileDisclosureScanRule",
                            "rails",
                            "active"),
                    new RuleInfo(
                            60508,
                            "com.crimsonwall.crimsonrules.scan.JetLeakScanRule",
                            "jetleak",
                            "active"),
                    new RuleInfo(
                            60509,
                            "com.crimsonwall.crimsonrules.scan.XmlInputHandlingScanRule",
                            "xml",
                            "active"),
                    new RuleInfo(
                            60510,
                            "com.crimsonwall.crimsonrules.scan.GoogleApiKeyScanRule",
                            "googleapi",
                            "active"),
                    new RuleInfo(
                            60511,
                            "com.crimsonwall.crimsonrules.scan.NoSqlInjectionScanRule",
                            "nosql",
                            "active"),
                    new RuleInfo(
                            60512,
                            "com.crimsonwall.crimsonrules.scan.Php2ShellScanRule",
                            "php2shell",
                            "active"),
                    new RuleInfo(
                            60513,
                            "com.crimsonwall.crimsonrules.scan.OAuthDiscoveryScanRule",
                            "oauth",
                            "active"),
                    new RuleInfo(
                            60514,
                            "com.crimsonwall.crimsonrules.scan.ParserDiscrepancyRule",
                            "parserdiscrepancy",
                            "active"),
                    new RuleInfo(
                            60515,
                            "com.crimsonwall.crimsonrules.scan.PrototypePollutionRule",
                            "prototypepollution",
                            "active"),
                    new RuleInfo(
                            60516,
                            "com.crimsonwall.crimsonrules.scan.OrmLeakRule",
                            "ormleak",
                            "active"),
                    new RuleInfo(
                            60517,
                            "com.crimsonwall.crimsonrules.scan.HostPathConfusionRule",
                            "hostpathconfusion",
                            "active"),
                    new RuleInfo(
                            60518,
                            "com.crimsonwall.crimsonrules.scan.NextjsMiddlewareBypassRule",
                            "nextjsmiddleware",
                            "active"),
                    new RuleInfo(
                            60519,
                            "com.crimsonwall.crimsonrules.scan.ViteDevServerScanRule",
                            "vite",
                            "active"),
                    new RuleInfo(
                            60520,
                            "com.crimsonwall.crimsonrules.scan.WordPressRestRouteConfusionRule",
                            "wordpresswp2shell",
                            "active"),
                    new RuleInfo(
                            60521,
                            "com.crimsonwall.crimsonrules.scan.StarletteBadHostScanRule",
                            "starlette",
                            "active"),
                    new RuleInfo(
                            60522,
                            "com.crimsonwall.crimsonrules.scan.LlmPromptInjectionRule",
                            "llmprompt",
                            "active"),
                    new RuleInfo(
                            60523,
                            "com.crimsonwall.crimsonrules.scan.CloudMetadataSsrfRule",
                            "cloudmetadata",
                            "active"),
                    new RuleInfo(
                            60524,
                            "com.crimsonwall.crimsonrules.scan.BucketExposureRule",
                            "bucketexposure",
                            "active"),
                    new RuleInfo(
                            60525,
                            "com.crimsonwall.crimsonrules.scan.EditorResidualFilesRule",
                            "editorfiles",
                            "active"),
                    new RuleInfo(
                            60526,
                            "com.crimsonwall.crimsonrules.scan.MagentoStyleSmugglerRule",
                            "magentotemplate",
                            "active"),
                    new RuleInfo(
                            60527,
                            "com.crimsonwall.crimsonrules.scan.ApacheAxisExposureScanRule",
                            "axis",
                            "active"),
                    new RuleInfo(
                            60528,
                            "com.crimsonwall.crimsonrules.scan.TeamCityBypassScanRule",
                            "teamcity",
                            "active"),
                    new RuleInfo(
                            60529,
                            "com.crimsonwall.crimsonrules.scan.ExpressionCveRule",
                            "expressioncve",
                            "active"),
                    new RuleInfo(
                            60530,
                            "com.crimsonwall.crimsonrules.scan.ApachePathTraversalScanRule",
                            "apachetraversal",
                            "active"),
                    new RuleInfo(
                            60531,
                            "com.crimsonwall.crimsonrules.scan.F5BigIipCveScanRule",
                            "f5",
                            "active"),
                    new RuleInfo(
                            60532,
                            "com.crimsonwall.crimsonrules.scan.CiscoAsaCveScanRule",
                            "ciscoasa",
                            "active"),
                    new RuleInfo(
                            60533,
                            "com.crimsonwall.crimsonrules.scan.WebLogicCveScanRule",
                            "weblogic",
                            "active"),
                    new RuleInfo(
                            60534,
                            "com.crimsonwall.crimsonrules.scan.JoomlaCveScanRule",
                            "joomla",
                            "active"),
                    new RuleInfo(
                            60535,
                            "com.crimsonwall.crimsonrules.scan.IvantiCveScanRule",
                            "ivanti",
                            "active"),
                    new RuleInfo(
                            60536,
                            "com.crimsonwall.crimsonrules.scan.ScreenConnectCveScanRule",
                            "screenconnect",
                            "active"),
                    new RuleInfo(
                            60537,
                            "com.crimsonwall.crimsonrules.scan.CheckPointCveScanRule",
                            "checkpoint",
                            "active"),
                    new RuleInfo(
                            60538,
                            "com.crimsonwall.crimsonrules.scan.PanOsCveScanRule",
                            "panos",
                            "active"),
                    new RuleInfo(
                            60539,
                            "com.crimsonwall.crimsonrules.scan.LangflowCveRule",
                            "langflow",
                            "active"),
                    new RuleInfo(
                            60540,
                            "com.crimsonwall.crimsonrules.scan.FortinetCveScanRule",
                            "fortinet",
                            "active"),
                    new RuleInfo(
                            60541,
                            "com.crimsonwall.crimsonrules.scan.ConfluenceSetupRestoreCveScanRule",
                            "confluencesetup",
                            "active"),
                    new RuleInfo(
                            60542,
                            "com.crimsonwall.crimsonrules.scan.JinjaSstiRule",
                            "jinja",
                            "active"),
                    new RuleInfo(
                            60543,
                            "com.crimsonwall.crimsonrules.scan.SpringActuatorSensitiveScanRule",
                            "actuator",
                            "active"),
                    new RuleInfo(
                            60544,
                            "com.crimsonwall.crimsonrules.scan.H2ConsoleScanRule",
                            "h2console",
                            "active"),
                    new RuleInfo(
                            60545,
                            "com.crimsonwall.crimsonrules.scan.ElasticsearchExposureScanRule",
                            "elasticsearch",
                            "active"),
                    new RuleInfo(
                            60546,
                            "com.crimsonwall.crimsonrules.scan.DockerApiScanRule",
                            "dockerapi",
                            "active"),
                    new RuleInfo(
                            60547,
                            "com.crimsonwall.crimsonrules.scan.KubernetesApiScanRule",
                            "kubernetes",
                            "active"),
                    new RuleInfo(
                            60548,
                            "com.crimsonwall.crimsonrules.scan.GraphQLIntrospectionScanRule",
                            "graphql",
                            "active"),
                    new RuleInfo(
                            60549,
                            "com.crimsonwall.crimsonrules.scan.PhpCgiCveRule",
                            "phpcgi",
                            "active"),
                    new RuleInfo(
                            60550,
                            "com.crimsonwall.crimsonrules.scan.ZabbixCveScanRule",
                            "zabbix",
                            "active"),
                    new RuleInfo(
                            60551,
                            "com.crimsonwall.crimsonrules.scan.OpenfireCveScanRule",
                            "openfire",
                            "active"),
                    new RuleInfo(
                            60552,
                            "com.crimsonwall.crimsonrules.scan.ColdFusionCveScanRule",
                            "coldfusion",
                            "active"),
                    new RuleInfo(
                            60553,
                            "com.crimsonwall.crimsonrules.scan.GoAnywhereCveScanRule",
                            "goanywhere",
                            "active"),
                    new RuleInfo(
                            60554,
                            "com.crimsonwall.crimsonrules.scan.ForgeRockCveScanRule",
                            "forgerock",
                            "active"),
                    new RuleInfo(
                            60555,
                            "com.crimsonwall.crimsonrules.scan.ArcadyanCveScanRule",
                            "arcadyan",
                            "active"),
                    new RuleInfo(
                            60556,
                            "com.crimsonwall.crimsonrules.scan.JolokiaExposureScanRule",
                            "jolokia",
                            "active"),
                    new RuleInfo(
                            60557,
                            "com.crimsonwall.crimsonrules.scan.CachePoisoningRule",
                            "cachepoisoning",
                            "active"),
                    new RuleInfo(
                            60558,
                            "com.crimsonwall.crimsonrules.scan.ApiDocsExposureScanRule",
                            "apidocs",
                            "active"),
                    new RuleInfo(
                            60559,
                            "com.crimsonwall.crimsonrules.scan.JenkinsScriptConsoleScanRule",
                            "jenkins",
                            "active"),
                    new RuleInfo(
                            60560,
                            "com.crimsonwall.crimsonrules.scan.PrometheusMetricsScanRule",
                            "prometheus",
                            "active"),
                    new RuleInfo(
                            60561,
                            "com.crimsonwall.crimsonrules.scan.SolrAdminScanRule",
                            "solr",
                            "active"),
                    new RuleInfo(
                            60562,
                            "com.crimsonwall.crimsonrules.scan.WordPressVersionRule",
                            "wordpress",
                            "active"),
                    new RuleInfo(
                            60563,
                            "com.crimsonwall.crimsonrules.scan.NginxSurfaceScanRule",
                            "nginxsurface",
                            "active"),
                    new RuleInfo(
                            60564,
                            "com.crimsonwall.crimsonrules.scan.WebShellActiveRule",
                            "webshellactive",
                            "active"),
                    new RuleInfo(
                            60565,
                            "com.crimsonwall.crimsonrules.scan.WebShellCanaryRule",
                            "webshellcanary",
                            "active"),
                    new RuleInfo(
                            60566,
                            "com.crimsonwall.crimsonrules.scan.WebSocketOriginRule",
                            "websocketorigin",
                            "active"),
                    new RuleInfo(
                            60567,
                            "com.crimsonwall.crimsonrules.scan.InternalServicesExposureScanRule",
                            "internalservices",
                            "active"),
                    new RuleInfo(
                            60568,
                            "com.crimsonwall.crimsonrules.scan.IdorRule",
                            "idor",
                            "active"),
                    new RuleInfo(
                            60569,
                            "com.crimsonwall.crimsonrules.scan.CmsVersionRule",
                            "cmsversion",
                            "active"),
                    new RuleInfo(
                            60570,
                            "com.crimsonwall.crimsonrules.scan.SourceMapRule",
                            "sourcemap",
                            "active"),
                    new RuleInfo(
                            60571,
                            "com.crimsonwall.crimsonrules.scan.GraphQLAccessReflectionRule",
                            "graphqlaccess",
                            "active"),
                    new RuleInfo(
                            60572,
                            "com.crimsonwall.crimsonrules.scan.KeycloakSecurityScanRule",
                            "keycloak",
                            "active"),
                    new RuleInfo(
                            60573,
                            "com.crimsonwall.crimsonrules.scan.IdentityServer4ScanRule",
                            "identityserver4",
                            "active"),
                    new RuleInfo(
                            60574,
                            "com.crimsonwall.crimsonrules.scan.JwtNullSignatureScanRule",
                            "jwt",
                            "active"),
                    new RuleInfo(
                            60575,
                            "com.crimsonwall.crimsonrules.scan.JwtSignatureAcceptanceScanRule",
                            "jwtinvalid",
                            "active"),
                    new RuleInfo(
                            60576,
                            "com.crimsonwall.crimsonrules.scan.PostQuantumTlsRule",
                            "pqctls",
                            "active"),
                    new RuleInfo(
                            60577,
                            "com.crimsonwall.crimsonrules.scan.PhpFpmSmuggleRule",
                            "phpfpmsmuggle",
                            "active"),
                    new RuleInfo(
                            60578,
                            "com.crimsonwall.crimsonrules.scan.IisFormsAuthBypassScanRule",
                            "iisforms",
                            "active"),
                    new RuleInfo(
                            60600,
                            "com.crimsonwall.crimsonrules.scan.WebShellUiPassiveRule",
                            "webshellui",
                            "passive"),
                    new RuleInfo(
                            60601,
                            "com.crimsonwall.crimsonrules.scan.WebShellTrafficPassiveRule",
                            "webshelltraffic",
                            "passive"),
                    new RuleInfo(
                            60602,
                            "com.crimsonwall.crimsonrules.scan.WebShellSourcePassiveRule",
                            "webshellsource",
                            "passive"),
                    new RuleInfo(
                            60603,
                            "com.crimsonwall.crimsonrules.scan.DeserializationPassiveRule",
                            "deserialization",
                            "passive"),
                    new RuleInfo(
                            60604,
                            "com.crimsonwall.crimsonrules.scan.IdentityServerVersionPassiveRule",
                            "identityserver4",
                            "passive"),
                    new RuleInfo(
                            60605,
                            "com.crimsonwall.crimsonrules.scan.JwtNullPassiveRule",
                            "jwtpassive",
                            "passive"));

    private RuleCatalog() {}
}
