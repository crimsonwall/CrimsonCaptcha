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

import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import org.apache.commons.httpclient.URI;
import org.json.JSONArray;
import org.json.JSONObject;
import org.json.JSONTokener;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Field-level mutation of requests across the shapes CrimsonCaptcha replays: GET query strings,
 * {@code application/x-www-form-urlencoded} bodies and JSON bodies (including nested object/array
 * paths such as {@code data.token}). Multi-valued keys are preserved when unrelated fields are
 * mutated.
 */
public final class RequestMutator {

    private RequestMutator() {}

    /** Whether the request body is a urlencoded form. */
    public static boolean isFormBody(HttpMessage msg) {
        return contentType(msg).contains("application/x-www-form-urlencoded");
    }

    /** Whether the request body is multipart/form-data. */
    public static boolean isMultipartBody(HttpMessage msg) {
        return contentType(msg).contains("multipart/form-data");
    }

    /** Whether the request body is JSON. */
    public static boolean isJsonBody(HttpMessage msg) {
        String ct = contentType(msg);
        if (ct.contains("json")) {
            return true;
        }
        String body = bodyOf(msg);
        if (body == null || body.isEmpty()) {
            return false;
        }
        String trimmed = body.trim();
        return (trimmed.startsWith("{") && trimmed.endsWith("}"))
                || (trimmed.startsWith("[") && trimmed.endsWith("]"));
    }

    private static String contentType(HttpMessage msg) {
        String ct = msg.getRequestHeader().getHeader("Content-Type");
        return ct == null ? "" : ct.toLowerCase(Locale.ROOT);
    }

    private static String bodyOf(HttpMessage msg) {
        return msg.getRequestBody() == null ? "" : msg.getRequestBody().toString();
    }

    /** Lists the mutable field names of a request (query params, form fields or JSON leaf paths). */
    public static List<String> fieldNames(HttpMessage msg) {
        if ("GET".equalsIgnoreCase(msg.getRequestHeader().getMethod())) {
            return new ArrayList<>(keys(parsePairs(queryOf(msg))));
        }
        if (isFormBody(msg)) {
            return new ArrayList<>(keys(parsePairs(bodyOf(msg))));
        }
        if (isMultipartBody(msg)) {
            MultipartForm form = parseMultipart(msg);
            return form == null ? List.of() : new ArrayList<>(form.names());
        }
        if (isJsonBody(msg)) {
            Object json = parseJsonValue(bodyOf(msg));
            List<String> names = new ArrayList<>();
            if (json != null) {
                collectJsonPaths(json, "", names);
            }
            return names;
        }
        return List.of();
    }

    private static List<String> keys(List<Map.Entry<String, String>> pairs) {
        List<String> out = new ArrayList<>();
        for (Map.Entry<String, String> e : pairs) {
            if (!out.contains(e.getKey())) {
                out.add(e.getKey());
            }
        }
        return out;
    }

    /** Removes a field; returns {@code true} when the field existed and was removed. */
    public static boolean removeField(HttpMessage msg, String name) {
        if ("GET".equalsIgnoreCase(msg.getRequestHeader().getMethod())) {
            List<Map.Entry<String, String>> params = parsePairs(queryOf(msg));
            if (!removePair(params, name)) {
                return false;
            }
            setQuery(msg, encodePairs(params));
            return true;
        }
        if (isFormBody(msg)) {
            List<Map.Entry<String, String>> params = parsePairs(bodyOf(msg));
            if (!removePair(params, name)) {
                return false;
            }
            msg.getRequestBody().setBody(encodePairs(params));
            return true;
        }
        if (isMultipartBody(msg)) {
            MultipartForm form = parseMultipart(msg);
            if (form == null || !form.remove(name)) {
                return false;
            }
            msg.getRequestBody().setBody(form.serialize());
            return true;
        }
        if (isJsonBody(msg)) {
            Object json = parseJsonValue(bodyOf(msg));
            if (json == null) {
                return false;
            }
            List<String> path = splitPath(name);
            if (!jsonRemove(json, path, 0)) {
                return false;
            }
            msg.getRequestBody().setBody(jsonSerialize(json));
            return true;
        }
        return false;
    }

    /** Sets a field value (adding it when absent); returns {@code true} on success. */
    public static boolean setFieldValue(HttpMessage msg, String name, String value) {
        if ("GET".equalsIgnoreCase(msg.getRequestHeader().getMethod())) {
            List<Map.Entry<String, String>> params = parsePairs(queryOf(msg));
            setPair(params, name, value);
            setQuery(msg, encodePairs(params));
            return true;
        }
        if (isFormBody(msg)) {
            List<Map.Entry<String, String>> params = parsePairs(bodyOf(msg));
            setPair(params, name, value);
            msg.getRequestBody().setBody(encodePairs(params));
            return true;
        }
        if (isMultipartBody(msg)) {
            MultipartForm form = parseMultipart(msg);
            if (form == null || !form.set(name, value == null ? "" : value)) {
                return false;
            }
            msg.getRequestBody().setBody(form.serialize());
            return true;
        }
        if (isJsonBody(msg)) {
            Object json = parseJsonValue(bodyOf(msg));
            if (json == null) {
                return false;
            }
            if (!jsonSet(json, splitPath(name), 0, value)) {
                return false;
            }
            msg.getRequestBody().setBody(jsonSerialize(json));
            return true;
        }
        return false;
    }

    /** Reads a field's current value, or {@code null}. */
    public static String getFieldValue(HttpMessage msg, String name) {
        if ("GET".equalsIgnoreCase(msg.getRequestHeader().getMethod())) {
            return firstValue(parsePairs(queryOf(msg)), name);
        }
        if (isFormBody(msg)) {
            return firstValue(parsePairs(bodyOf(msg)), name);
        }
        if (isMultipartBody(msg)) {
            MultipartForm form = parseMultipart(msg);
            return form == null ? null : form.get(name);
        }
        if (isJsonBody(msg)) {
            Object json = parseJsonValue(bodyOf(msg));
            if (json != null) {
                Object value = jsonGet(json, splitPath(name), 0);
                if (value != null && value != JSONObject.NULL) {
                    return value.toString();
                }
            }
        }
        return null;
    }

    // --- cookie helpers ------------------------------------------------------

    /** Lists cookie names present in the request's Cookie header(s). */
    public static List<String> cookieNames(HttpMessage msg) {
        List<String> names = new ArrayList<>();
        for (Map.Entry<String, String> e : parseCookies(msg)) {
            names.add(e.getKey());
        }
        return names;
    }

    /** Reads a cookie value from the request, or {@code null} when absent. */
    public static String getCookie(HttpMessage msg, String name) {
        for (Map.Entry<String, String> e : parseCookies(msg)) {
            if (e.getKey().equals(name)) {
                return e.getValue();
            }
        }
        return null;
    }

    /** Sets a cookie value in the request's Cookie header, preserving every other cookie. */
    public static boolean setCookie(HttpMessage msg, String name, String value) {
        if (msg == null || msg.getRequestHeader() == null || name == null || name.isEmpty()) {
            return false;
        }
        List<Map.Entry<String, String>> cookies = parseCookies(msg);
        String v = value == null ? "" : value;
        int first = -1;
        for (int i = 0; i < cookies.size(); i++) {
            if (cookies.get(i).getKey().equals(name)) {
                if (first < 0) {
                    first = i;
                }
            }
        }
        if (first < 0) {
            cookies.add(new AbstractMap.SimpleEntry<>(name, v));
        } else {
            cookies.set(first, new AbstractMap.SimpleEntry<>(name, v));
            for (int i = cookies.size() - 1; i > first; i--) {
                if (cookies.get(i).getKey().equals(name)) {
                    cookies.remove(i);
                }
            }
        }
        writeCookies(msg, cookies);
        return true;
    }

    /** Removes a cookie from the request; returns {@code true} when it existed. */
    public static boolean removeCookie(HttpMessage msg, String name) {
        if (msg == null || msg.getRequestHeader() == null || name == null || name.isEmpty()) {
            return false;
        }
        List<Map.Entry<String, String>> cookies = parseCookies(msg);
        boolean removed = false;
        for (int i = cookies.size() - 1; i >= 0; i--) {
            if (cookies.get(i).getKey().equals(name)) {
                cookies.remove(i);
                removed = true;
            }
        }
        if (removed) {
            writeCookies(msg, cookies);
        }
        return removed;
    }

    private static List<Map.Entry<String, String>> parseCookies(HttpMessage msg) {
        List<Map.Entry<String, String>> out = new ArrayList<>();
        if (msg == null || msg.getRequestHeader() == null) {
            return out;
        }
        StringBuilder raw = new StringBuilder();
        for (org.parosproxy.paros.network.HttpHeaderField h : msg.getRequestHeader().getHeaders()) {
            if (h.getName() != null && h.getName().equalsIgnoreCase("Cookie")) {
                if (raw.length() > 0) {
                    raw.append(';');
                }
                raw.append(h.getValue() == null ? "" : h.getValue());
            }
        }
        for (String part : raw.toString().split(";")) {
            String token = part.trim();
            if (token.isEmpty()) {
                continue;
            }
            int eq = token.indexOf('=');
            String key = (eq < 0 ? token : token.substring(0, eq)).trim();
            String value = eq < 0 ? "" : token.substring(eq + 1).trim();
            if (!key.isEmpty()) {
                out.add(new AbstractMap.SimpleEntry<>(key, value));
            }
        }
        return out;
    }

    private static void writeCookies(HttpMessage msg, List<Map.Entry<String, String>> cookies) {
        if (cookies.isEmpty()) {
            msg.getRequestHeader().setHeader("Cookie", null);
            return;
        }
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : cookies) {
            if (sb.length() > 0) {
                sb.append("; ");
            }
            sb.append(e.getKey()).append('=').append(e.getValue() == null ? "" : e.getValue());
        }
        msg.getRequestHeader().setHeader("Cookie", sb.toString());
    }

    /** Reads the challenge token, whether it travels as a body field or a header. */
    public static String getToken(HttpMessage msg, String field, String header) {
        if (field != null) {
            return getFieldValue(msg, field);
        }
        if (header != null) {
            return msg.getRequestHeader().getHeader(header);
        }
        return null;
    }

    /** Removes the challenge token from whichever carrier holds it. */
    public static boolean removeToken(HttpMessage msg, String field, String header) {
        if (field != null) {
            return removeField(msg, field);
        }
        if (header != null && msg.getRequestHeader().getHeader(header) != null) {
            msg.getRequestHeader().setHeader(header, null);
            return true;
        }
        return false;
    }

    /** Sets the challenge token on whichever carrier holds it. */
    public static boolean setToken(HttpMessage msg, String field, String header, String value) {
        if (field != null) {
            return setFieldValue(msg, field, value);
        }
        if (header != null) {
            msg.getRequestHeader().setHeader(header, value);
            return true;
        }
        return false;
    }

    // --- multipart helpers --------------------------------------------------

    private static final class MultipartPart {
        final String headers;
        final String name;
        String body;

        MultipartPart(String headers, String name, String body) {
            this.headers = headers;
            this.name = name;
            this.body = body;
        }
    }

    private static final class MultipartForm {
        final String boundary;
        final List<MultipartPart> parts;

        MultipartForm(String boundary, List<MultipartPart> parts) {
            this.boundary = boundary;
            this.parts = parts;
        }

        List<String> names() {
            List<String> out = new ArrayList<>();
            for (MultipartPart part : parts) {
                if (part.name != null) {
                    out.add(part.name);
                }
            }
            return out;
        }

        String get(String name) {
            for (MultipartPart part : parts) {
                if (name.equals(part.name)) {
                    return part.body;
                }
            }
            return null;
        }

        boolean set(String name, String value) {
            for (MultipartPart part : parts) {
                if (name.equals(part.name)) {
                    part.body = value;
                    return true;
                }
            }
            parts.add(
                    new MultipartPart(
                            "Content-Disposition: form-data; name=\"" + name + "\"", name, value));
            return true;
        }

        boolean remove(String name) {
            boolean removed = false;
            for (int i = parts.size() - 1; i >= 0; i--) {
                if (name.equals(parts.get(i).name)) {
                    parts.remove(i);
                    removed = true;
                }
            }
            return removed;
        }

        String serialize() {
            StringBuilder sb = new StringBuilder();
            for (MultipartPart part : parts) {
                sb.append("--").append(boundary).append("\r\n");
                sb.append(part.headers).append("\r\n\r\n");
                sb.append(part.body == null ? "" : part.body).append("\r\n");
            }
            sb.append("--").append(boundary).append("--\r\n");
            return sb.toString();
        }
    }

    private static String multipartBoundary(HttpMessage msg) {
        String ct = msg.getRequestHeader().getHeader("Content-Type");
        if (ct == null) {
            return null;
        }
        for (String part : ct.split(";")) {
            String p = part.trim();
            if (p.toLowerCase(Locale.ROOT).startsWith("boundary=")) {
                String b = p.substring("boundary=".length()).trim();
                if (b.startsWith("\"") && b.endsWith("\"") && b.length() >= 2) {
                    b = b.substring(1, b.length() - 1);
                }
                return b.isEmpty() ? null : b;
            }
        }
        return null;
    }

    /**
     * Parses a text-only multipart form. Returns {@code null} when the boundary is missing, the
     * body is malformed, or any part is a file upload (binary parts are never rewritten, so
     * mutation fails closed).
     */
    private static MultipartForm parseMultipart(HttpMessage msg) {
        String boundary = multipartBoundary(msg);
        if (boundary == null) {
            return null;
        }
        String body = bodyOf(msg);
        if (body == null || body.isEmpty()) {
            return null;
        }
        String delimiter = "--" + boundary;
        String[] rawParts = body.split(Pattern.quote(delimiter));
        List<MultipartPart> parts = new ArrayList<>();
        for (String raw : rawParts) {
            if (raw.isEmpty() || raw.startsWith("--")) {
                continue;
            }
            String segment = raw;
            if (segment.startsWith("\r\n")) {
                segment = segment.substring(2);
            } else if (segment.startsWith("\n")) {
                segment = segment.substring(1);
            }
            if (segment.isEmpty()) {
                continue;
            }
            int headerEnd = segment.indexOf("\r\n\r\n");
            int sepLen = 4;
            if (headerEnd < 0) {
                headerEnd = segment.indexOf("\n\n");
                sepLen = 2;
            }
            if (headerEnd < 0) {
                return null;
            }
            String headers = segment.substring(0, headerEnd);
            String value = segment.substring(headerEnd + sepLen);
            if (value.endsWith("\r\n")) {
                value = value.substring(0, value.length() - 2);
            } else if (value.endsWith("\n")) {
                value = value.substring(0, value.length() - 1);
            }
            if (headers.toLowerCase(Locale.ROOT).contains("filename=")) {
                // Binary/file parts cannot be safely rewritten as text.
                return null;
            }
            String name = null;
            for (String line : headers.split("\r?\n")) {
                if (line.toLowerCase(Locale.ROOT).startsWith("content-disposition:")) {
                    java.util.regex.Matcher m =
                            Pattern.compile("(?i)name=\"([^\"]*)\"").matcher(line);
                    if (m.find()) {
                        name = m.group(1);
                    }
                }
            }
            parts.add(new MultipartPart(headers, name, value));
        }
        return parts.isEmpty() ? null : new MultipartForm(boundary, parts);
    }

    // --- query helpers ------------------------------------------------------

    private static String queryOf(HttpMessage msg) {
        URI uri = msg.getRequestHeader().getURI();
        if (uri == null) {
            return "";
        }
        // Read the escaped form, so that each value is decoded one time only.
        String query = uri.getEscapedQuery();
        return query == null ? "" : query;
    }

    private static void setQuery(HttpMessage msg, String query) {
        try {
            URI uri = (URI) msg.getRequestHeader().getURI().clone();
            uri.setEscapedQuery(query);
            msg.getRequestHeader().setURI(uri);
        } catch (Exception e) {
            // URI clone/encoding failure — leave request unchanged.
        }
    }

    /** Parses {@code a=1&b=2} into an ordered first-value map (convenience API). */
    public static LinkedHashMap<String, String> parseQuery(String query) {
        LinkedHashMap<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<String, String> pair : parsePairs(query)) {
            out.putIfAbsent(pair.getKey(), pair.getValue());
        }
        return out;
    }

    private static List<Map.Entry<String, String>> parsePairs(String query) {
        List<Map.Entry<String, String>> out = new ArrayList<>();
        if (query == null || query.isEmpty()) {
            return out;
        }
        for (String pair : query.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String key = eq < 0 ? pair : pair.substring(0, eq);
            String value = eq < 0 ? "" : pair.substring(eq + 1);
            out.add(new AbstractMap.SimpleEntry<>(decode(key), decode(value)));
        }
        return out;
    }

    private static boolean removePair(List<Map.Entry<String, String>> pairs, String name) {
        boolean removed = false;
        for (int i = pairs.size() - 1; i >= 0; i--) {
            if (pairs.get(i).getKey().equals(name)) {
                pairs.remove(i);
                removed = true;
            }
        }
        return removed;
    }

    private static void setPair(List<Map.Entry<String, String>> pairs, String name, String value) {
        String v = value == null ? "" : value;
        int first = -1;
        for (int i = 0; i < pairs.size(); i++) {
            if (pairs.get(i).getKey().equals(name)) {
                if (first < 0) {
                    first = i;
                }
            }
        }
        if (first < 0) {
            pairs.add(new AbstractMap.SimpleEntry<>(name, v));
            return;
        }
        // Replace the first occurrence in place and drop duplicates so servers that read the
        // first (or last) value cannot see the unmutated token.
        pairs.set(first, new AbstractMap.SimpleEntry<>(name, v));
        for (int i = pairs.size() - 1; i > first; i--) {
            if (pairs.get(i).getKey().equals(name)) {
                pairs.remove(i);
            }
        }
    }

    private static String firstValue(List<Map.Entry<String, String>> pairs, String name) {
        for (Map.Entry<String, String> pair : pairs) {
            if (pair.getKey().equals(name)) {
                return pair.getValue();
            }
        }
        return null;
    }

    /** Encodes an ordered map back into {@code a=1&b=2}. */
    public static String encode(LinkedHashMap<String, String> params) {
        List<Map.Entry<String, String>> pairs = new ArrayList<>();
        for (Map.Entry<String, String> e : params.entrySet()) {
            pairs.add(new AbstractMap.SimpleEntry<>(e.getKey(), e.getValue()));
        }
        return encodePairs(pairs);
    }

    private static String encodePairs(List<Map.Entry<String, String>> params) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : params) {
            if (sb.length() > 0) {
                sb.append('&');
            }
            sb.append(encodeComponent(e.getKey()))
                    .append('=')
                    .append(encodeComponent(e.getValue() == null ? "" : e.getValue()));
        }
        return sb.toString();
    }

    private static String encodeComponent(String s) {
        try {
            return URLEncoder.encode(s, StandardCharsets.UTF_8.name());
        } catch (UnsupportedEncodingException e) {
            return s;
        }
    }

    static String decode(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8.name());
        } catch (UnsupportedEncodingException | IllegalArgumentException e) {
            // A value such as "100%" is not valid encoding. Keep it as it is.
            return s;
        }
    }

    // --- JSON path helpers --------------------------------------------------

    private static Object parseJsonValue(String body) {
        try {
            Object value = new JSONTokener(body).nextValue();
            if (value instanceof JSONObject || value instanceof JSONArray) {
                return value;
            }
            return null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String jsonSerialize(Object json) {
        if (json instanceof JSONArray) {
            return ((JSONArray) json).toString();
        }
        return ((JSONObject) json).toString();
    }

    private static void collectJsonPaths(Object node, String prefix, List<String> out) {
        if (node instanceof JSONObject) {
            JSONObject obj = (JSONObject) node;
            for (String key : obj.keySet()) {
                String path = prefix.isEmpty() ? key : prefix + "." + key;
                Object value = obj.opt(key);
                if (value instanceof JSONObject || value instanceof JSONArray) {
                    collectJsonPaths(value, path, out);
                } else {
                    out.add(path);
                }
            }
        } else if (node instanceof JSONArray) {
            JSONArray arr = (JSONArray) node;
            for (int i = 0; i < arr.length(); i++) {
                String path = prefix.isEmpty() ? String.valueOf(i) : prefix + "." + i;
                Object value = arr.opt(i);
                if (value instanceof JSONObject || value instanceof JSONArray) {
                    collectJsonPaths(value, path, out);
                } else {
                    out.add(path);
                }
            }
        }
    }

    private static List<String> splitPath(String path) {
        List<String> segments = new ArrayList<>();
        for (String part : path.split("\\.")) {
            if (!part.isEmpty()) {
                segments.add(part);
            }
        }
        return segments;
    }

    private static Object jsonGet(Object node, List<String> path, int index) {
        if (index >= path.size()) {
            return node;
        }
        String segment = path.get(index);
        if (node instanceof JSONObject) {
            JSONObject obj = (JSONObject) node;
            if (!obj.has(segment)) {
                return null;
            }
            return jsonGet(obj.opt(segment), path, index + 1);
        }
        if (node instanceof JSONArray) {
            JSONArray arr = (JSONArray) node;
            int i = arrayIndex(segment);
            if (i < 0 || i >= arr.length()) {
                return null;
            }
            return jsonGet(arr.opt(i), path, index + 1);
        }
        return null;
    }

    private static boolean jsonSet(Object node, List<String> path, int index, String value) {
        if (path.isEmpty() || index >= path.size()) {
            return false;
        }
        String segment = path.get(index);
        boolean last = index == path.size() - 1;
        if (node instanceof JSONObject) {
            JSONObject obj = (JSONObject) node;
            if (last) {
                obj.put(segment, coerceLike(obj.opt(segment), value));
                return true;
            }
            if (!obj.has(segment)) {
                return false;
            }
            return jsonSet(obj.opt(segment), path, index + 1, value);
        }
        if (node instanceof JSONArray) {
            JSONArray arr = (JSONArray) node;
            int i = arrayIndex(segment);
            if (i < 0 || i >= arr.length()) {
                return false;
            }
            if (last) {
                arr.put(i, coerceLike(arr.opt(i), value));
                return true;
            }
            return jsonSet(arr.opt(i), path, index + 1, value);
        }
        return false;
    }

    private static boolean jsonRemove(Object node, List<String> path, int index) {
        if (path.isEmpty() || index >= path.size()) {
            return false;
        }
        String segment = path.get(index);
        boolean last = index == path.size() - 1;
        if (node instanceof JSONObject) {
            JSONObject obj = (JSONObject) node;
            if (last) {
                return obj.remove(segment) != null;
            }
            if (!obj.has(segment)) {
                return false;
            }
            return jsonRemove(obj.opt(segment), path, index + 1);
        }
        if (node instanceof JSONArray) {
            JSONArray arr = (JSONArray) node;
            int i = arrayIndex(segment);
            if (i < 0 || i >= arr.length()) {
                return false;
            }
            if (last) {
                arr.remove(i);
                return true;
            }
            return jsonRemove(arr.opt(i), path, index + 1);
        }
        return false;
    }

    /** Keeps numeric/boolean JSON field types stable when the new value parses to that type. */
    private static Object coerceLike(Object existing, String value) {
        if (value == null) {
            return "";
        }
        if (existing instanceof Boolean) {
            if ("true".equalsIgnoreCase(value) || "false".equalsIgnoreCase(value)) {
                return Boolean.parseBoolean(value);
            }
            return value;
        }
        if (existing instanceof Number) {
            try {
                if (existing instanceof Float || existing instanceof Double) {
                    return Double.parseDouble(value);
                }
                return Long.parseLong(value);
            } catch (NumberFormatException e) {
                return value;
            }
        }
        return value;
    }

    private static int arrayIndex(String segment) {
        try {
            return Integer.parseInt(segment);
        } catch (NumberFormatException e) {
            return -1;
        }
    }
}
