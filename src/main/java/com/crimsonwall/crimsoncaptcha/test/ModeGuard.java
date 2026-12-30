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
package com.crimsonwall.crimsoncaptcha.test;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.model.Model;

/**
 * Safety rail that keeps the test engine inside ZAP's operating mode: in Safe mode no probe is
 * ever sent, and in Protected mode only in-scope targets are probed. Standard and Attack modes
 * are unrestricted.
 */
public final class ModeGuard {

    private static final Logger LOGGER = LogManager.getLogger(ModeGuard.class);

    private ModeGuard() {}

    /**
     * @param actionUrl the URL the probes would be sent to
     * @return {@code null} when probing is allowed, otherwise a human-readable reason
     */
    public static String blockReason(String actionUrl) {
        Control control;
        try {
            control = Control.getSingleton();
        } catch (Exception e) {
            // Not running inside a full ZAP instance (e.g. unit tests) — allow.
            return null;
        }
        if (control == null) {
            return null;
        }
        Control.Mode mode;
        try {
            mode = control.getMode();
        } catch (Exception e) {
            LOGGER.warn("Could not determine ZAP mode; refusing to probe", e);
            return "unable to determine ZAP operating mode";
        }
        if (mode == null) {
            return null;
        }
        if (mode == Control.Mode.protect) {
            boolean inScope = false;
            try {
                inScope = Model.getSingleton().getSession().isInScope(actionUrl);
            } catch (Exception e) {
                LOGGER.warn("Could not determine scope for {}; refusing to probe", actionUrl, e);
                inScope = false;
            }
            return blockReason(mode, inScope);
        }
        return blockReason(mode, true);
    }

    /**
     * Pure policy evaluation used by {@link #blockReason(String)} and by unit tests.
     *
     * @param mode ZAP operating mode
     * @param inScope whether the target is in scope
     * @return {@code null} when probing is allowed, otherwise a human-readable reason
     */
    public static String blockReason(Control.Mode mode, boolean inScope) {
        if (mode == null) {
            return null;
        }
        switch (mode) {
            case safe:
                return "ZAP is in Safe mode";
            case protect:
                return inScope
                        ? null
                        : "target is out of scope and ZAP is in Protected mode";
            default:
                return null;
        }
    }
}
