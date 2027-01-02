import org.zaproxy.gradle.addon.AddOnStatus

plugins {
    id("java-library")
    jacoco
    alias(libs.plugins.spotless)
    alias(libs.plugins.zaproxy.addon)
    alias(libs.plugins.zaproxy.common)
}

description = "Completeness and correctness testing of anti-automation controls (CAPTCHAs, challenges, honeypots, time-traps) in ZAP."

// Optional Automation Framework integration. When the automation add-on jar is available it is
// compiled as an optional extension (ZAP only loads it when the automation add-on is present).
val automationAddonJar =
    providers.gradleProperty("automationAddonJar").getOrElse(
        "${System.getProperty("user.home")}/.ZAP/plugin/automation-beta-0.62.0.zap",
    )
val hasAutomationAddon = file(automationAddonJar).isFile

if (!hasAutomationAddon) {
    sourceSets {
        main {
            java {
                exclude("com/crimsonwall/crimsoncaptcha/af/**")
            }
        }
        test {
            java {
                exclude("com/crimsonwall/crimsoncaptcha/af/**")
            }
        }
    }
}

zapAddOn {
    addOnName.set("Crimson Captcha")
    addOnStatus.set(AddOnStatus.BETA)

    manifest {
        zapVersion.set("2.17.0")
        author.set("Renico Koen / CrimsonWall")
        url.set("https://github.com/crimsonwall/crimsoncaptcha")
        helpSet {
            baseName.set("com.crimsonwall.crimsoncaptcha.resources.help.helpset")
        }
        extensions {
            register("com.crimsonwall.crimsoncaptcha.ExtensionCrimsonCaptcha")
            if (hasAutomationAddon) {
                register("com.crimsonwall.crimsoncaptcha.af.ExtensionCrimsonCaptchaAutomation") {
                    classnames {
                        allowed.set(listOf("com.crimsonwall.crimsoncaptcha.af"))
                    }
                    dependencies {
                        addOns {
                            register("automation") {
                                version.set(">= 0.62.0")
                            }
                        }
                    }
                }
            }
        }
        pscanrules {
            register("com.crimsonwall.crimsoncaptcha.scan.CrimsonCaptchaPassiveScanner")
        }
        ascanrules {
            register("com.crimsonwall.crimsoncaptcha.scan.CaptchaEnforcementScanRule")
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
    // ZAP core does not expose org.json to add-ons; bundle it until it is shaded or relocated.
    implementation("org.json:json:20231013")
    if (hasAutomationAddon) {
        compileOnly(files(automationAddonJar))
        compileOnly("com.fasterxml.jackson.core:jackson-annotations:2.18.2")
    }

    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
    testImplementation("org.mockito:mockito-core:5.14.2")
    testImplementation("org.zaproxy:zap:2.17.0")
    if (hasAutomationAddon) {
        testImplementation(files(automationAddonJar))
        testImplementation("com.fasterxml.jackson.core:jackson-annotations:2.18.2")
    }
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    // Use a throwaway home. The tests must not change the real ZAP home of the user.
    val zapTestHome = layout.buildDirectory.dir("test-zap-home").get().asFile
    systemProperty("user.home", zapTestHome.absolutePath)
    systemProperty("java.awt.headless", "true")
    doFirst { zapTestHome.mkdirs() }
}

tasks.jacocoTestReport {
    dependsOn(tasks.test)
    reports {
        xml.required.set(true)
        html.required.set(true)
    }
}

tasks.test {
    finalizedBy(tasks.jacocoTestReport)
}

spotless {
    java {
        clearSteps()
        removeUnusedImports()
        trimTrailingWhitespace()
        endWithNewline()
        licenseHeader(
            """
            /*
             * CrimsonCaptcha - Anti-Automation Control Verification for ZAP.
             *
             * Renico Koen / Crimson Wall / 2026.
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
                register("com.crimsonwall.crimsoncaptcha.mcp.ExtensionCrimsonCaptchaMcp") {
                    classnames {
                        allowed.set(listOf("com.crimsonwall.crimsoncaptcha.mcp"))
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
        java.exclude("com/crimsonwall/crimsoncaptcha/mcp/**")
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
