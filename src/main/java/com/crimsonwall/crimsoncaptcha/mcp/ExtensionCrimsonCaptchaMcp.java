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
package com.crimsonwall.crimsoncaptcha.mcp;

import com.crimsonwall.crimsoncaptcha.ExtensionCrimsonCaptcha;
import com.crimsonwall.crimsoncaptcha.catalog.ControlStore;
import java.util.List;
import java.util.Map;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.Extension;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.zaproxy.addon.mcp.ExtensionMcp;

/** Loads only with the MCP add-on. It registers the tools of this add-on. */
public class ExtensionCrimsonCaptchaMcp extends ExtensionAdaptor {

    public static final String NAME = "ExtensionCrimsonCaptchaMcp";

    private McpBridge bridge;

    public ExtensionCrimsonCaptchaMcp() {
        super(NAME);
    }

    @Override
    public List<Class<? extends Extension>> getDependencies() {
        return List.of(ExtensionCrimsonCaptcha.class, ExtensionMcp.class);
    }

    private static <T extends Extension> T extension(Class<T> c) {
        return Control.getSingleton().getExtensionLoader().getExtension(c);
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);
        bridge = new McpBridge(extension(ExtensionMcp.class).getToolRegistry(), "captcha");
        bridge.add(
                "test_host",
                "Tests CAPTCHA and CSRF enforcement of the controls seen on the host of a URL.",
                "login",
                "changes-state",
                Map.of("url", "A URL on the host"),
                List.of("url"),
                args -> {
                    String url = McpBridge.requireScope(args.get("url"));
                    return McpBridge.action(
                            "crimsoncaptcha", "testHost",
                            Map.of("host", ControlStore.hostOf(url)));
                });
        bridge.add(
                "outcomes",
                "Gets the CAPTCHA and CSRF test outcomes.",
                "",
                "read-only",
                Map.of(),
                List.of(),
                args -> McpBridge.view("crimsoncaptcha", "outcomes", Map.of()));
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        if (bridge != null) {
            bridge.removeAll();
        }
    }

    @Override
    public String getUIName() {
        return "CrimsonCaptcha MCP support";
    }

    @Override
    public String getDescription() {
        return "Gives AI clients the tools of CrimsonCaptcha.";
    }
}
