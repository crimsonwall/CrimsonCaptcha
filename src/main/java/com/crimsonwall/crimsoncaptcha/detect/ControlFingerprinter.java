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
package com.crimsonwall.crimsoncaptcha.detect;

import com.crimsonwall.crimsoncaptcha.catalog.DetectionCatalog;
import com.crimsonwall.crimsoncaptcha.catalog.VendorDefinition;
import java.util.ArrayList;
import java.util.List;

/**
 * Runs the data-driven detection catalog over responses. Thin wrapper so callers (passive
 * scanner, request listener) share one matching path.
 */
public final class ControlFingerprinter {

    private final DetectionCatalog catalog;

    public ControlFingerprinter(DetectionCatalog catalog) {
        this.catalog = catalog;
    }

    public DetectionCatalog getCatalog() {
        return catalog;
    }

    /**
     * Identifies the anti-automation vendors present in a response body.
     *
     * @param body the response body
     * @return vendor hits, including site keys and documented test-key matches
     */
    public List<DetectionCatalog.VendorHit> fingerprint(String body) {
        return catalog.matchBody(body);
    }

    /**
     * Resolves which vendor's response-token field a given field name is, if any.
     *
     * @param fieldName form parameter name or JSON body key
     */
    public DetectionCatalog.VendorHit tokenFieldOwner(String fieldName) {
        if (fieldName == null) {
            return null;
        }
        // JSON field names may be nested paths ("data.recaptcha_token"); match the leaf name.
        int dot = fieldName.lastIndexOf('.');
        String leaf = dot >= 0 ? fieldName.substring(dot + 1) : fieldName;
        return catalog.matchTokenField(leaf)
                .map(def -> new DetectionCatalog.VendorHit(def, null, fieldName, null))
                .orElse(null);
    }

    /**
     * Resolves every vendor whose token-field patterns match a field name (for disambiguating
     * vendors that share a compatibility field name, e.g. hCaptcha and reCAPTCHA).
     */
    public List<DetectionCatalog.VendorHit> tokenFieldOwners(String fieldName) {
        List<DetectionCatalog.VendorHit> out = new ArrayList<>();
        if (fieldName == null) {
            return out;
        }
        int dot = fieldName.lastIndexOf('.');
        String leaf = dot >= 0 ? fieldName.substring(dot + 1) : fieldName;
        for (VendorDefinition def : catalog.matchTokenFields(leaf)) {
            out.add(new DetectionCatalog.VendorHit(def, null, fieldName, null));
        }
        return out;
    }

    /**
     * Resolves which vendor's token header a given request header name is, if any.
     *
     * @param headerName request header name (case-insensitive)
     */
    public DetectionCatalog.VendorHit tokenHeaderOwner(String headerName) {
        return catalog.matchTokenHeader(headerName)
                .map(def -> new DetectionCatalog.VendorHit(def, null, headerName, null))
                .orElse(null);
    }

    /**
     * Resolves which vendor's token cookie a given cookie name is, if any.
     *
     * @param cookieName cookie name
     */
    public DetectionCatalog.VendorHit tokenCookieOwner(String cookieName) {
        return catalog.matchTokenCookie(cookieName)
                .map(def -> new DetectionCatalog.VendorHit(def, null, cookieName, null))
                .orElse(null);
    }
}
