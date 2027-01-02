import org.zaproxy.gradle.addon.AddOnStatus

plugins {
    id("java-library")
    alias(libs.plugins.spotless)
    alias(libs.plugins.zaproxy.addon)
    alias(libs.plugins.zaproxy.common)
}

description = "Additional high-signal active scan rules for ZAP, filling gaps left by the built-in Active Scanner and inspired by Burp's ActiveScan++."

// The OAST add-on of the local ZAP installation. The build compiles against it to call
// ExtensionOast/OastService/OastPayload, which are not published to Maven Central.
val zapDir =
    providers.gradleProperty("zapDir").getOrElse("${System.getProperty("user.home")}/ZAP_2.17.1")
val oastAddonJar =
    providers.gradleProperty("oastAddonJar").getOrElse("$zapDir/plugin/oast-beta-0.26.0.zap")

zapAddOn {
    addOnName.set("Crimson Rules")
    addOnStatus.set(AddOnStatus.BETA)

    manifest {
        zapVersion.set("2.17.0")
        author.set("Renico Koen / CrimsonWall")
        url.set("https://github.com/crimsonwall/crimsonrules")
        helpSet {
            baseName.set("com.crimsonwall.crimsonrules.resources.help%LC%.helpset")
            localeToken.set("%LC%")
        }
        dependencies {
            addOns {
                register("oast") {
                    version.set(">= 0.26.0")
                }
            }
        }
        extensions {
            register("com.crimsonwall.crimsonrules.ExtensionCrimsonRules")
        }
        ascanrules {
            register("com.crimsonwall.crimsonrules.scan.HostHeaderInjectionScanRule")
            register("com.crimsonwall.crimsonrules.scan.EsiInjectionScanRule")
            register("com.crimsonwall.crimsonrules.scan.InputTransformationScanRule")
            register("com.crimsonwall.crimsonrules.scan.BlindCodeInjectionScanRule")
            register("com.crimsonwall.crimsonrules.scan.StrutsOgnlContentTypeScanRule")
            register("com.crimsonwall.crimsonrules.scan.StrutsNamespaceOgnlScanRule")
            register("com.crimsonwall.crimsonrules.scan.RailsFileDisclosureScanRule")
            register("com.crimsonwall.crimsonrules.scan.JetLeakScanRule")
            register("com.crimsonwall.crimsonrules.scan.XmlInputHandlingScanRule")
            register("com.crimsonwall.crimsonrules.scan.GoogleApiKeyScanRule")
            register("com.crimsonwall.crimsonrules.scan.NoSqlInjectionScanRule")
            register("com.crimsonwall.crimsonrules.scan.Php2ShellScanRule")
            register("com.crimsonwall.crimsonrules.scan.OAuthDiscoveryScanRule")
            register("com.crimsonwall.crimsonrules.scan.ParserDiscrepancyRule")
            register("com.crimsonwall.crimsonrules.scan.PrototypePollutionRule")
            register("com.crimsonwall.crimsonrules.scan.OrmLeakRule")
            register("com.crimsonwall.crimsonrules.scan.HostPathConfusionRule")
            register("com.crimsonwall.crimsonrules.scan.NextjsMiddlewareBypassRule")
            register("com.crimsonwall.crimsonrules.scan.ViteDevServerScanRule")
            register("com.crimsonwall.crimsonrules.scan.WordPressRestRouteConfusionRule")
            register("com.crimsonwall.crimsonrules.scan.StarletteBadHostScanRule")
            register("com.crimsonwall.crimsonrules.scan.LlmPromptInjectionRule")
            register("com.crimsonwall.crimsonrules.scan.CloudMetadataSsrfRule")
            register("com.crimsonwall.crimsonrules.scan.BucketExposureRule")
            register("com.crimsonwall.crimsonrules.scan.EditorResidualFilesRule")
            register("com.crimsonwall.crimsonrules.scan.MagentoStyleSmugglerRule")
            register("com.crimsonwall.crimsonrules.scan.ApacheAxisExposureScanRule")
            register("com.crimsonwall.crimsonrules.scan.TeamCityBypassScanRule")
            register("com.crimsonwall.crimsonrules.scan.ExpressionCveRule")
            register("com.crimsonwall.crimsonrules.scan.ApachePathTraversalScanRule")
            register("com.crimsonwall.crimsonrules.scan.F5BigIipCveScanRule")
            register("com.crimsonwall.crimsonrules.scan.CiscoAsaCveScanRule")
            register("com.crimsonwall.crimsonrules.scan.WebLogicCveScanRule")
            register("com.crimsonwall.crimsonrules.scan.JoomlaCveScanRule")
            register("com.crimsonwall.crimsonrules.scan.IvantiCveScanRule")
            register("com.crimsonwall.crimsonrules.scan.ScreenConnectCveScanRule")
            register("com.crimsonwall.crimsonrules.scan.CheckPointCveScanRule")
            register("com.crimsonwall.crimsonrules.scan.PanOsCveScanRule")
            register("com.crimsonwall.crimsonrules.scan.LangflowCveRule")
            register("com.crimsonwall.crimsonrules.scan.FortinetCveScanRule")
            register("com.crimsonwall.crimsonrules.scan.ConfluenceSetupRestoreCveScanRule")
            register("com.crimsonwall.crimsonrules.scan.JinjaSstiRule")
            register("com.crimsonwall.crimsonrules.scan.SpringActuatorSensitiveScanRule")
            register("com.crimsonwall.crimsonrules.scan.H2ConsoleScanRule")
            register("com.crimsonwall.crimsonrules.scan.ElasticsearchExposureScanRule")
            register("com.crimsonwall.crimsonrules.scan.DockerApiScanRule")
            register("com.crimsonwall.crimsonrules.scan.KubernetesApiScanRule")
            register("com.crimsonwall.crimsonrules.scan.GraphQLIntrospectionScanRule")
            register("com.crimsonwall.crimsonrules.scan.PhpCgiCveRule")
            register("com.crimsonwall.crimsonrules.scan.ZabbixCveScanRule")
            register("com.crimsonwall.crimsonrules.scan.OpenfireCveScanRule")
            register("com.crimsonwall.crimsonrules.scan.ColdFusionCveScanRule")
            register("com.crimsonwall.crimsonrules.scan.GoAnywhereCveScanRule")
            register("com.crimsonwall.crimsonrules.scan.ForgeRockCveScanRule")
            register("com.crimsonwall.crimsonrules.scan.ArcadyanCveScanRule")
            register("com.crimsonwall.crimsonrules.scan.JolokiaExposureScanRule")
            register("com.crimsonwall.crimsonrules.scan.CachePoisoningRule")
            register("com.crimsonwall.crimsonrules.scan.ApiDocsExposureScanRule")
            register("com.crimsonwall.crimsonrules.scan.JenkinsScriptConsoleScanRule")
            register("com.crimsonwall.crimsonrules.scan.PrometheusMetricsScanRule")
            register("com.crimsonwall.crimsonrules.scan.SolrAdminScanRule")
            register("com.crimsonwall.crimsonrules.scan.WordPressVersionRule")
            register("com.crimsonwall.crimsonrules.scan.NginxSurfaceScanRule")
            register("com.crimsonwall.crimsonrules.scan.WebShellActiveRule")
            register("com.crimsonwall.crimsonrules.scan.WebShellCanaryRule")
            register("com.crimsonwall.crimsonrules.scan.WebSocketOriginRule")
            register("com.crimsonwall.crimsonrules.scan.InternalServicesExposureScanRule")
            register("com.crimsonwall.crimsonrules.scan.IdorRule")
            register("com.crimsonwall.crimsonrules.scan.CmsVersionRule")
            register("com.crimsonwall.crimsonrules.scan.SourceMapRule")
            register("com.crimsonwall.crimsonrules.scan.GraphQLAccessReflectionRule")
            register("com.crimsonwall.crimsonrules.scan.KeycloakSecurityScanRule")
            register("com.crimsonwall.crimsonrules.scan.IdentityServer4ScanRule")
            register("com.crimsonwall.crimsonrules.scan.JwtNullSignatureScanRule")
            register("com.crimsonwall.crimsonrules.scan.JwtSignatureAcceptanceScanRule")
            register("com.crimsonwall.crimsonrules.scan.PostQuantumTlsRule")
            register("com.crimsonwall.crimsonrules.scan.PhpFpmSmuggleRule")
            register("com.crimsonwall.crimsonrules.scan.IisFormsAuthBypassScanRule")
        }
        pscanrules {
            register("com.crimsonwall.crimsonrules.scan.WebShellUiPassiveRule")
            register("com.crimsonwall.crimsonrules.scan.WebShellTrafficPassiveRule")
            register("com.crimsonwall.crimsonrules.scan.WebShellSourcePassiveRule")
            register("com.crimsonwall.crimsonrules.scan.DeserializationPassiveRule")
            register("com.crimsonwall.crimsonrules.scan.IdentityServerVersionPassiveRule")
            register("com.crimsonwall.crimsonrules.scan.JwtNullPassiveRule")
        }
    }
}

repositories {
    mavenCentral()
}

group = "org.zaproxy.addon"

configure<JavaPluginExtension> {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs = options.compilerArgs + "-Xlint:processing"
    options.compilerArgs = options.compilerArgs - "-Werror"
}

dependencies {
    compileOnly("org.zaproxy:zap:2.17.0")
    compileOnly("biz.aQute.bnd:biz.aQute.bnd.annotation:7.2.3")
    compileOnly("com.google.code.findbugs:findbugs-annotations:3.0.1")
    compileOnly(files(oastAddonJar))
    implementation("org.json:json:20231013")

    testImplementation("org.zaproxy:zap:2.17.0")
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
    testImplementation("org.mockito:mockito-core:5.14.2")
    testImplementation(files(oastAddonJar))
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.10.2")
}

tasks.test {
    useJUnitPlatform()
    // Use a throwaway home. The tests must not change the real ZAP home of the user.
    val zapTestHome = layout.buildDirectory.dir("test-zap-home").get().asFile
    systemProperty("user.home", zapTestHome.absolutePath)
    systemProperty("java.awt.headless", "true")
    doFirst { zapTestHome.mkdirs() }
}

spotless {
    java {
        clearSteps()
        licenseHeader(
            """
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
            """.trimIndent(),
        )
    }
}

// Optional MCP support. ZAP loads it only when the MCP add-on is present.
// The MCP add-on file: the property, then the ZAP home, then the copy beside Crimson Assist.
val mcpAddonJar =
    listOfNotNull(
        providers.gradleProperty("mcpAddonJar").orNull,
        "${System.getProperty("user.home")}/.ZAP/plugin/mcp-alpha-0.5.0.zap",
        "../crimsonassist/libs/mcp-alpha-0.5.0.zap",
    ).map { file(it) }.let { files -> files.firstOrNull { it.isFile } ?: files.last() }

if (mcpAddonJar.isFile) {
    zapAddOn {
        manifest {
            extensions {
                register("com.crimsonwall.crimsonrules.mcp.ExtensionCrimsonRulesMcp") {
                    classnames {
                        allowed.set(listOf("com.crimsonwall.crimsonrules.mcp"))
                    }
                    dependencies {
                        addOns {
                            register("mcp") {
                                version.set(">= 0.5.0")
                            }
                        }
                    }
                }
            }
        }
    }
    dependencies {
        "compileOnly"(files(mcpAddonJar))
    }
} else {
    logger.warn("MCP tools are NOT in this build. Use -PmcpAddonJar=<path of the mcp add-on file>.")
    sourceSets.named("main") {
        java.exclude("com/crimsonwall/crimsonrules/mcp/**")
    }
}

// The zaproxy plugin also checks the format of each properties file. Gradle caches and build
// output of each level are not source, for example buildSrc/.gradle in a fresh copy.
spotless {
    format("properties") {
        targetExclude(
            "**/Messages_*_*.properties",
            "**/gradle.properties",
            "**/gradle-wrapper.properties",
            "**/.gradle/**",
            "**/build/**",
        )
    }
}
