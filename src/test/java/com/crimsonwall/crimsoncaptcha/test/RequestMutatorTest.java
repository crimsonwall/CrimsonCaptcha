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

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;

class RequestMutatorTest {

    private static HttpMessage post(String contentType, String body) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader(
                new HttpRequestHeader("POST http://example.com/login HTTP/1.1\r\nHost: example.com"));
        if (contentType != null) {
            msg.getRequestHeader().setHeader("Content-Type", contentType);
        }
        msg.getRequestBody().setBody(body);
        return msg;
    }

    private static HttpMessage get(String uri) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader(new HttpRequestHeader("GET " + uri + " HTTP/1.1\r\nHost: example.com"));
        return msg;
    }

    @Test
    void removesAndSetsFormFields() throws Exception {
        HttpMessage msg =
                post(
                        "application/x-www-form-urlencoded",
                        "username=bob&g-recaptcha-response=TOKEN123&csrf=zzz");
        assertTrue(RequestMutator.removeField(msg, "g-recaptcha-response"));
        assertFalse(RequestMutator.getFieldValue(msg, "g-recaptcha-response") != null);
        assertEquals("bob", RequestMutator.getFieldValue(msg, "username"));

        RequestMutator.setFieldValue(msg, "g-recaptcha-response", "NEW");
        assertEquals("NEW", RequestMutator.getFieldValue(msg, "g-recaptcha-response"));
        assertEquals(
                "username=bob&csrf=zzz&g-recaptcha-response=NEW", msg.getRequestBody().toString());
    }

    @Test
    void mutatesJsonBodies() throws Exception {
        HttpMessage msg =
                post("application/json", "{\"username\":\"bob\",\"recaptcha_token\":\"TOK\"}");
        assertTrue(RequestMutator.isJsonBody(msg));
        assertTrue(RequestMutator.removeField(msg, "recaptcha_token"));
        RequestMutator.setFieldValue(msg, "recaptcha_token", "GARBAGE");
        assertEquals("GARBAGE", RequestMutator.getFieldValue(msg, "recaptcha_token"));
        List<String> names = RequestMutator.fieldNames(msg);
        assertEquals(2, names.size());
        assertTrue(names.contains("username"));
        assertTrue(names.contains("recaptcha_token"));
    }

    @Test
    void mutatesGetQueries() throws Exception {
        HttpMessage msg = get("http://example.com/search?q=1&captcha=abc");
        RequestMutator.removeField(msg, "captcha");
        assertFalse(msg.getRequestHeader().getURI().toString().contains("captcha"));
        RequestMutator.setFieldValue(msg, "q", "new value");
        assertTrue(msg.getRequestHeader().getURI().toString().contains("q=new+value"));
        assertEquals("new value", RequestMutator.getFieldValue(msg, "q"));
    }

    @Test
    void preservesDuplicateKeysWhenMutatingOtherFields() throws Exception {
        HttpMessage msg =
                post(
                        "application/x-www-form-urlencoded",
                        "tag=a&tag=b&g-recaptcha-response=TOKEN&tag=c");
        assertTrue(RequestMutator.removeField(msg, "g-recaptcha-response"));
        assertEquals("tag=a&tag=b&tag=c", msg.getRequestBody().toString());
        RequestMutator.setFieldValue(msg, "g-recaptcha-response", "NEW");
        assertEquals("tag=a&tag=b&tag=c&g-recaptcha-response=NEW", msg.getRequestBody().toString());
    }

    @Test
    void setsAndRemovesNestedJsonFields() throws Exception {
        HttpMessage msg =
                post(
                        "application/json",
                        "{\"data\":{\"recaptcha_token\":\"OLD\",\"user\":\"bob\"},\"items\":[\"x\"]}");
        assertTrue(RequestMutator.fieldNames(msg).contains("data.recaptcha_token"));
        assertEquals("OLD", RequestMutator.getFieldValue(msg, "data.recaptcha_token"));
        RequestMutator.setFieldValue(msg, "data.recaptcha_token", "NEW");
        assertEquals("NEW", RequestMutator.getFieldValue(msg, "data.recaptcha_token"));
        assertTrue(RequestMutator.removeField(msg, "data.recaptcha_token"));
        assertNull(RequestMutator.getFieldValue(msg, "data.recaptcha_token"));
        assertEquals("bob", RequestMutator.getFieldValue(msg, "data.user"));
    }

    @Test
    void readsSetsAndRemovesCookiesPreservingOthers() throws Exception {
        HttpMessage msg = post("application/x-www-form-urlencoded", "a=1");
        msg.getRequestHeader().setHeader("Cookie", "other=1; aws-waf-token=OLD; keep=2");
        assertEquals("OLD", RequestMutator.getCookie(msg, "aws-waf-token"));
        assertTrue(RequestMutator.setCookie(msg, "aws-waf-token", "NEW"));
        assertEquals("NEW", RequestMutator.getCookie(msg, "aws-waf-token"));
        assertEquals("1", RequestMutator.getCookie(msg, "other"));
        assertEquals("2", RequestMutator.getCookie(msg, "keep"));
        assertTrue(RequestMutator.removeCookie(msg, "aws-waf-token"));
        assertNull(RequestMutator.getCookie(msg, "aws-waf-token"));
        assertEquals("1", RequestMutator.getCookie(msg, "other"));
        RequestMutator.setCookie(msg, "added", "x");
        assertTrue(RequestMutator.cookieNames(msg).contains("added"));
    }

    @Test
    void mutatesTopLevelAndNestedJsonArrays() throws Exception {
        HttpMessage msg =
                post(
                        "application/json",
                        "[{\"recaptcha_token\":\"OLD\"},{\"recaptcha_token\":\"TWO\"}]");
        assertTrue(RequestMutator.fieldNames(msg).contains("0.recaptcha_token"));
        assertEquals("OLD", RequestMutator.getFieldValue(msg, "0.recaptcha_token"));
        assertTrue(RequestMutator.setFieldValue(msg, "0.recaptcha_token", "NEW"));
        assertEquals("NEW", RequestMutator.getFieldValue(msg, "0.recaptcha_token"));
        assertEquals("TWO", RequestMutator.getFieldValue(msg, "1.recaptcha_token"));
        assertTrue(RequestMutator.removeField(msg, "1.recaptcha_token"));
        assertNull(RequestMutator.getFieldValue(msg, "1.recaptcha_token"));
    }

    @Test
    void mutatesTextMultipartPartsAndFailsClosedOnFiles() throws Exception {
        String boundary = "testbound";
        String body =
                "--"
                        + boundary
                        + "\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n"
                        + "--"
                        + boundary
                        + "\r\nContent-Disposition: form-data; name=\"captcha\"\r\n\r\nOLD\r\n--"
                        + boundary
                        + "--\r\n";
        HttpMessage msg =
                post("multipart/form-data; boundary=" + boundary, body);
        assertTrue(RequestMutator.fieldNames(msg).contains("username"));
        assertTrue(RequestMutator.fieldNames(msg).contains("captcha"));
        assertEquals("OLD", RequestMutator.getFieldValue(msg, "captcha"));
        assertTrue(RequestMutator.setFieldValue(msg, "captcha", "NEW"));
        assertEquals("NEW", RequestMutator.getFieldValue(msg, "captcha"));
        assertEquals("alice", RequestMutator.getFieldValue(msg, "username"));
        assertTrue(RequestMutator.removeField(msg, "captcha"));
        assertFalse(RequestMutator.fieldNames(msg).contains("captcha"));
        assertEquals("alice", RequestMutator.getFieldValue(msg, "username"));

        String withFile =
                "--"
                        + boundary
                        + "\r\nContent-Disposition: form-data; name=\"captcha\"\r\n\r\nOLD\r\n"
                        + "--"
                        + boundary
                        + "\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"a.txt\"\r\n\r\ndata\r\n--"
                        + boundary
                        + "--\r\n";
        HttpMessage fileMsg = post("multipart/form-data; boundary=" + boundary, withFile);
        assertTrue(RequestMutator.fieldNames(fileMsg).isEmpty());
        assertFalse(RequestMutator.setFieldValue(fileMsg, "captcha", "NEW"));
        assertFalse(RequestMutator.removeField(fileMsg, "captcha"));
    }

    @Test
    void mutatesGraphqlVariablesPaths() throws Exception {
        HttpMessage msg =
                post(
                        "application/json",
                        "{\"query\":\"mutation Login($input: LoginInput!){login(input:$input){ok}}\","
                                + "\"variables\":{\"input\":{\"username\":\"alice\",\"captcha\":\"OLD\"}}}");
        assertTrue(RequestMutator.fieldNames(msg).contains("variables.input.captcha"));
        assertEquals("OLD", RequestMutator.getFieldValue(msg, "variables.input.captcha"));
        assertTrue(RequestMutator.setFieldValue(msg, "variables.input.captcha", "NEW"));
        assertEquals("NEW", RequestMutator.getFieldValue(msg, "variables.input.captcha"));
        assertEquals("alice", RequestMutator.getFieldValue(msg, "variables.input.username"));
        assertTrue(RequestMutator.removeField(msg, "variables.input.captcha"));
        assertNull(RequestMutator.getFieldValue(msg, "variables.input.captcha"));
    }

    @Test
    void preservesJsonScalarTypesWhenCompatible() throws Exception {
        HttpMessage msg =
                post(
                        "application/json",
                        "{\"count\":5,\"flag\":true,\"name\":\"alice\",\"captcha\":\"OLD\"}");
        assertTrue(RequestMutator.setFieldValue(msg, "count", "42"));
        assertTrue(RequestMutator.setFieldValue(msg, "flag", "false"));
        assertTrue(RequestMutator.setFieldValue(msg, "captcha", "NEW"));
        org.json.JSONObject json = new org.json.JSONObject(msg.getRequestBody().toString());
        assertEquals(42, ((Number) json.get("count")).intValue());
        assertEquals(Boolean.FALSE, json.get("flag"));
        assertEquals("NEW", json.get("captcha"));
        assertTrue(RequestMutator.setFieldValue(msg, "count", "not-a-number"));
        json = new org.json.JSONObject(msg.getRequestBody().toString());
        assertEquals("not-a-number", json.get("count"));
    }

    @Test
    void encodesSpecialValues() {
        java.util.LinkedHashMap<String, String> params = new java.util.LinkedHashMap<>();
        params.put("a", "x y&=z");
        String encoded = RequestMutator.encode(params);
        java.util.LinkedHashMap<String, String> parsed = RequestMutator.parseQuery(encoded);
        assertEquals("x y&=z", parsed.get("a"));
    }
}
