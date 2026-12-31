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

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.regex.Pattern;
import net.htmlparser.jericho.Element;
import net.htmlparser.jericho.HTMLElementName;
import net.htmlparser.jericho.Source;

/**
 * Extracts forms and their fields from an HTML page, flagging structural anti-automation
 * controls (honeypot fields, time traps) that are not vendor widgets.
 *
 * <p>Handles GET and {@code application/x-www-form-urlencoded} POST forms; multipart forms are
 * reported as unsupported and skipped by the test engine.
 */
public final class FormParser {

    /** A parsed form with its successful-control field set and structural flags. */
    public static final class ParsedForm {
        public final String actionUrl;
        public final String method;
        public final boolean multipart;
        public final LinkedHashMap<String, String> fields;
        public final List<String> honeypotFields;
        public final List<String> timeTrapFields;

        ParsedForm(
                String actionUrl,
                String method,
                boolean multipart,
                LinkedHashMap<String, String> fields,
                List<String> honeypotFields,
                List<String> timeTrapFields) {
            this.actionUrl = actionUrl;
            this.method = method;
            this.multipart = multipart;
            this.fields = fields;
            this.honeypotFields = honeypotFields;
            this.timeTrapFields = timeTrapFields;
        }
    }

    // A trap word can be in any part of the name. A common word must be the last part.
    private static final Pattern HONEYPOT_NAME =
            Pattern.compile(
                    "(?i)(?:(^|_)(hp|honeypot|honey|leave[_-]?empty|do[_-]?not[_-]?fill"
                            + "|fill[_-]?later)(?![a-z])"
                            + "|(^|_)(e?mail|url|website|web_?site|phone|tel|trap|bot|spam|company"
                            + "|organisation|organization)\\d*$)");

    // Real hidden fields that are often empty: link targets and check states.
    private static final Pattern REAL_FIELD_NAME = Pattern.compile("(?i)_(url|uri|verified)$");

    // Redirect targets that have no separator, such as returnUrl.
    private static final Pattern REDIRECT_NAME =
            Pattern.compile("(?i)(return|redirect|next|callback|success|cancel|back|ref)[_-]?url$");

    private static final Pattern HIDDEN_CLASS =
            Pattern.compile("(?i)(^|\\s)(hp|hidden|visuallyhidden|sr-only|offscreen)($|\\s)");

    private static final Pattern HIDDEN_STYLE =
            Pattern.compile("(?i)(display\\s*:\\s*none|visibility\\s*:\\s*hidden|opacity\\s*:\\s*0(?:\\.0*)?(?![\\d.]))");

    private static final Pattern TIME_TRAP_NAME =
            Pattern.compile(
                    "(?i)(^|_)(time|timer|stamp|elapsed|duration|form_?build|form_?time|page_?time"
                            + "|load_?time|start_?time|t0|ts|seconds)");

    private static final Pattern NUMERIC =
            Pattern.compile("\\d{4,13}");

    private FormParser() {}

    /**
     * Parses all supported forms from an HTML document.
     *
     * @param html the HTML source
     * @param baseUrl the URL of the page, used to resolve relative form actions
     */
    public static List<ParsedForm> parse(String html, String baseUrl) {
        List<ParsedForm> out = new ArrayList<>();
        if (html == null || html.isEmpty()) {
            return out;
        }
        Source source = new Source(html);
        source.fullSequentialParse();
        List<Element> forms = source.getAllElements(HTMLElementName.FORM);
        for (Element form : forms) {
            ParsedForm parsed = parseForm(form, baseUrl);
            if (parsed != null) {
                out.add(parsed);
            }
        }
        return out;
    }

    private static ParsedForm parseForm(Element form, String baseUrl) {
        String action = attr(form, "action");
        String method = attr(form, "method");
        String enctype = attr(form, "enctype");
        if (method == null || method.isEmpty()) {
            method = "GET";
        }
        boolean multipart =
                enctype != null && enctype.toLowerCase().contains("multipart");

        String actionUrl = resolve(action, baseUrl);
        if (actionUrl == null) {
            return null;
        }

        LinkedHashMap<String, String> fields = new LinkedHashMap<>();
        List<String> honeypots = new ArrayList<>();
        List<String> timeTraps = new ArrayList<>();

        for (Element input : form.getAllElements(HTMLElementName.INPUT)) {
            String name = attr(input, "name");
            if (name == null || name.isEmpty()) {
                continue;
            }
            String type = lowerOrDefault(attr(input, "type"), "text");
            String value = attr(input, "value");
            if (hasAttr(input, "disabled")) {
                // Disabled controls are never submitted (and are sometimes part of the trap).
                continue;
            }
            switch (type) {
                case "submit":
                case "button":
                case "image":
                case "reset":
                case "file":
                    continue;
                case "checkbox":
                case "radio":
                    if (!hasAttr(input, "checked")) {
                        continue;
                    }
                    fields.putIfAbsent(name, value == null ? "on" : value);
                    continue;
                default:
                    break;
            }

            if ("hidden".equals(type)) {
                if (value == null || value.isEmpty()) {
                    if (HONEYPOT_NAME.matcher(name).find()
                            && !REAL_FIELD_NAME.matcher(name).find()
                            && !REDIRECT_NAME.matcher(name).find()) {
                        honeypots.add(name);
                        continue;
                    }
                }
                if (TIME_TRAP_NAME.matcher(name).find() && isNumeric(value)) {
                    timeTraps.add(name);
                }
                fields.putIfAbsent(name, value == null ? "" : value);
                continue;
            }

            boolean hiddenLike =
                    hasClassOrStyleHidden(input) || isHiddenByAncestor(input, form);
            // Visible-typed input hidden with CSS/ARIA or inside a hidden wrapper is a honeypot.
            if (HONEYPOT_NAME.matcher(name).find() && hiddenLike) {
                honeypots.add(name);
                continue;
            }
            if (TIME_TRAP_NAME.matcher(name).find() && isNumeric(value) && hiddenLike) {
                timeTraps.add(name);
            }

            fields.putIfAbsent(name, value == null ? "" : value);
        }

        for (Element select : form.getAllElements(HTMLElementName.SELECT)) {
            String name = attr(select, "name");
            if (name == null || name.isEmpty()) {
                continue;
            }
            if (HONEYPOT_NAME.matcher(name).find()
                    && (hasClassOrStyleHidden(select) || isHiddenByAncestor(select, form))) {
                honeypots.add(name);
                continue;
            }
            String selected = null;
            List<Element> options = select.getAllElements(HTMLElementName.OPTION);
            for (Element option : options) {
                String val = attr(option, "value");
                if (hasAttr(option, "selected")) {
                    selected = val == null ? "" : val;
                    break;
                }
                if (selected == null) {
                    selected = val == null ? "" : val;
                }
            }
            fields.putIfAbsent(name, selected == null ? "" : selected);
        }

        for (Element ta : form.getAllElements(HTMLElementName.TEXTAREA)) {
            String name = attr(ta, "name");
            if (name == null || name.isEmpty()) {
                continue;
            }
            if (HONEYPOT_NAME.matcher(name).find()
                    && (hasClassOrStyleHidden(ta) || isHiddenByAncestor(ta, form))) {
                honeypots.add(name);
                continue;
            }
            fields.putIfAbsent(
                    name,
                    ta.getContent() == null
                            ? ""
                            : ta.getContent().getTextExtractor().toString());
        }

        return new ParsedForm(actionUrl, method.toUpperCase(), multipart, fields, honeypots, timeTraps);
    }

    private static boolean hasClassOrStyleHidden(Element el) {
        String ariaHidden = attr(el, "aria-hidden");
        if (ariaHidden != null && "true".equalsIgnoreCase(ariaHidden)) {
            return true;
        }
        if (hasAttr(el, "hidden")) {
            return true;
        }
        String cls = attr(el, "class");
        if (cls != null && HIDDEN_CLASS.matcher(cls).find()) {
            return true;
        }
        String style = attr(el, "style");
        return style != null && HIDDEN_STYLE.matcher(style).find();
    }

    /** True when an ancestor up to the form is hidden (wrapper-style CSS/ARIA honeypots). */
    private static boolean isHiddenByAncestor(Element el, Element form) {
        Element parent = el.getParentElement();
        while (parent != null && parent != form) {
            if (hasClassOrStyleHidden(parent)) {
                return true;
            }
            parent = parent.getParentElement();
        }
        return false;
    }

    private static boolean isNumeric(String value) {
        return value != null && NUMERIC.matcher(value).matches();
    }

    private static String attr(Element el, String name) {
        String v = el.getAttributeValue(name);
        return v == null || v.isEmpty() ? null : v;
    }

    /** True when the attribute is present at all (including valueless boolean attributes). */
    private static boolean hasAttr(Element el, String name) {
        return el.getAttributes().get(name) != null;
    }

    private static String lowerOrDefault(String v, String def) {
        if (v == null || v.isEmpty()) {
            return def;
        }
        return v.toLowerCase();
    }

    /** Resolves a (possibly relative) action against the page URL. */
    public static String resolve(String action, String baseUrl) {
        if (action == null || action.isEmpty()) {
            return baseUrl;
        }
        try {
            if (action.startsWith("http://") || action.startsWith("https://")) {
                return action;
            }
            if (baseUrl == null || baseUrl.isEmpty()) {
                return null;
            }
            if (action.startsWith("?")) {
                // A query-only action keeps the script name of the page.
                int cut = baseUrl.indexOf('?');
                String path = cut < 0 ? baseUrl : baseUrl.substring(0, cut);
                int hash = path.indexOf('#');
                return (hash < 0 ? path : path.substring(0, hash)) + action;
            }
            return URI.create(baseUrl).resolve(action).toString();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
