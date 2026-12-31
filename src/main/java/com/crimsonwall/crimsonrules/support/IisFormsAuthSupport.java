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

import java.io.IOException;
import java.io.StringReader;
import java.security.SecureRandom;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.apache.commons.httpclient.Header;
import org.apache.commons.httpclient.HttpState;
import org.apache.commons.httpclient.StatusLine;
import org.apache.commons.httpclient.URI;
import org.apache.commons.httpclient.URIException;
import org.apache.commons.httpclient.methods.GetMethod;
import org.parosproxy.paros.core.scanner.AbstractPlugin;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.HostProcess;
import org.parosproxy.paros.core.scanner.ScannerParam;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpHeaderField;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpSender;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.xml.sax.ErrorHandler;
import org.xml.sax.InputSource;
import org.xml.sax.SAXParseException;

/**
 * Safe, read-only support for CVE-2026-105519 (Microsoft IIS path-equivalence / ASP.NET Forms
 * authentication bypass). It only sends GET requests and only decides whether a protected
 * {@code web.config} was disclosed. It never builds or submits a ViewState payload.
 */
public final class IisFormsAuthSupport {

    public static final String CONFIG_FILE = "web.config";
    public static final String CONFIGURATION_MARKER = "<configuration";
    private static final int MAX_BODY_CHARS = Support.MAX_BODY_CHARS;
    private static final SecureRandom RANDOM = new SecureRandom();

    private static final List<String> CREDENTIAL_HEADERS = List.of(
            HttpHeader.COOKIE,
            HttpHeader.AUTHORIZATION,
            HttpHeader.PROXY_AUTHORIZATION,
            "X-API-Key",
            "X-Auth-Token");

    private static final Pattern MACHINE_KEY =
            Pattern.compile("(?i)<\\s*machineKey\\b");
    // Comments and CDATA can hold old secrets. An open section runs to the end of the body.
    private static final Pattern HIDDEN_SECTION =
            Pattern.compile("(?s)<!--.*?(?:-->|$)|<!\\[CDATA\\[.*?(?:\\]\\]>|$)");
    private static final Pattern TAG_START = Pattern.compile("<(/?)([A-Za-z_][\\w.:-]*+)");
    private static final Pattern ATTRIBUTE = Pattern.compile(
            "\\s++([A-Za-z_][\\w.:-]*+)\\s*+=\\s*+(\"[^\"]*+\"|'[^']*+')");
    private static final Pattern TAG_END = Pattern.compile("\\s*+(/?)>");
    /** These attributes name a setting. All other attribute values are hidden. */
    private static final Set<String> NAME_ATTRIBUTES = Set.of("key", "name");

    private static final ErrorHandler SILENT_ERROR_HANDLER = new ErrorHandler() {
        @Override
        public void warning(SAXParseException exception) {
            // Ignore parser warnings; the input is untrusted response data.
        }

        @Override
        public void error(SAXParseException exception) {
            // Ignore parser errors; fall back to the marker checks.
        }

        @Override
        public void fatalError(SAXParseException exception) {
            // Ignore parser errors; fall back to the marker checks.
        }
    };

    private IisFormsAuthSupport() {
    }

    /** A match on recognizable ASP.NET configuration content. */
    public record ConfigMatch(boolean matched, int confidence, String marker) {
        static final ConfigMatch NONE = new ConfigMatch(false, Alert.CONFIDENCE_LOW, "");
    }

    /** Outcome of comparing the control and crafted responses. */
    public record Finding(
            boolean vulnerable,
            int confidence,
            int controlStatus,
            int attackStatus,
            boolean machineKeyPresent,
            String marker) {
        static Finding none(int controlStatus, int attackStatus) {
            return new Finding(false, Alert.CONFIDENCE_LOW, controlStatus, attackStatus, false, "");
        }
    }

    public static String newNonce() {
        byte[] bytes = new byte[16];
        RANDOM.nextBytes(bytes);
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            out.append(Character.forDigit((b >>> 4) & 0xF, 16));
            out.append(Character.forDigit(b & 0xF, 16));
        }
        return out.toString();
    }

    public static String controlPath() {
        return "/" + CONFIG_FILE;
    }

    public static String controlQuery(String nonce) {
        return "rid=" + nonce;
    }

    public static String controlTarget(String nonce) {
        return controlPath() + "?" + controlQuery(nonce);
    }

    public static String attackPath() {
        return "/(X(A))/" + CONFIG_FILE + ".js/ssssss/..";
    }

    public static String attackQuery(String nonce) {
        // Literal backslashes and the second '?' are part of the path-equivalence trigger.
        return "\\..\\\\\\?rid=" + nonce;
    }

    public static String attackTarget(String nonce) {
        return attackPath() + "?" + attackQuery(nonce);
    }

    /** Prepares an anonymous GET request for the given raw path and query. */
    public static void configureRequest(HttpMessage msg, String rawPath, String rawQuery)
            throws URIException {
        applyExactTarget(msg, rawPath, rawQuery);
        HttpRequestHeader header = msg.getRequestHeader();
        header.setMethod(HttpRequestHeader.GET);
        msg.getRequestBody().setBody("");
        header.setContentLength(0);
        header.setHeader(HttpHeader.TRANSFER_ENCODING, null);
        header.setHeader(HttpHeader.CONTENT_TYPE, null);
        for (String name : CREDENTIAL_HEADERS) {
            header.setHeader(name, null);
        }
        header.setHeader(HttpHeader.IF_MODIFIED_SINCE, null);
        header.setHeader(HttpHeader.IF_NONE_MATCH, null);
        header.setHeader(HttpHeader.ACCEPT_ENCODING, "identity");
        header.setHeader(HttpRequestHeader.ACCEPT, "*/*");
        msg.setRequestingUser(null);
    }

    private static void applyExactTarget(HttpMessage msg, String rawPath, String rawQuery)
            throws URIException {
        HttpRequestHeader header = msg.getRequestHeader();
        URI current = header.getURI();
        String scheme = current != null && current.getScheme() != null
                ? current.getScheme() : (header.isSecure() ? HttpHeader.HTTPS : HttpHeader.HTTP);
        String host = current != null ? current.getHost() : null;
        if (host == null || host.isEmpty()) {
            host = header.getHostName();
        }
        int port = current != null ? current.getPort() : -1;
        if (port <= 0) {
            port = header.getHostPort();
        }
        if (port <= 0) {
            port = HttpHeader.HTTPS.equalsIgnoreCase(scheme) ? 443 : 80;
        }
        header.setURI(new ExactRequestUri(scheme, host, port, rawPath, rawQuery));
    }

    /** Inspects a response for recognizable ASP.NET web.config content. */
    public static ConfigMatch looksLikeWebConfig(String body) {
        if (body == null || body.isEmpty()) {
            return ConfigMatch.NONE;
        }
        String text = body.length() > MAX_BODY_CHARS ? body.substring(0, MAX_BODY_CHARS) : body;
        if (text.startsWith("\uFEFF")) {
            text = text.substring(1);
        }
        String lower = text.toLowerCase(Locale.ROOT);
        if (!lower.contains(CONFIGURATION_MARKER)) {
            return ConfigMatch.NONE;
        }
        String stripped = lower.stripLeading();
        if (stripped.startsWith("<!doctype html") || stripped.startsWith("<html")) {
            return ConfigMatch.NONE;
        }
        Boolean configurationRoot = parseConfigurationRoot(text);
        if (Boolean.TRUE.equals(configurationRoot)) {
            return new ConfigMatch(true, Alert.CONFIDENCE_HIGH, CONFIGURATION_MARKER);
        }
        if (Boolean.FALSE.equals(configurationRoot)) {
            // Valid XML with a different root element is not a web.config file.
            return ConfigMatch.NONE;
        }
        if (!stripped.startsWith("<")) {
            return ConfigMatch.NONE;
        }
        if (lower.contains("</configuration>") && hasConfigSection(lower)) {
            return new ConfigMatch(true, Alert.CONFIDENCE_MEDIUM, CONFIGURATION_MARKER);
        }
        return ConfigMatch.NONE;
    }

    private static boolean hasConfigSection(String lower) {
        return lower.contains("<system.web")
                || lower.contains("<system.webserver")
                || lower.contains("<connectionstrings")
                || lower.contains("<appsettings")
                || lower.contains("<machinekey")
                || lower.contains("<configsections")
                || lower.contains("<location")
                || lower.contains("<system.diagnostics");
    }

    /** Returns true/false when the body is valid XML, or null when it cannot be parsed. */
    private static Boolean parseConfigurationRoot(String text) {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(false);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
            DocumentBuilder builder = factory.newDocumentBuilder();
            builder.setErrorHandler(SILENT_ERROR_HANDLER);
            Document doc = builder.parse(new InputSource(new StringReader(text)));
            Element root = doc.getDocumentElement();
            if (root == null) {
                return null;
            }
            String name = root.getLocalName() != null ? root.getLocalName() : root.getTagName();
            return "configuration".equalsIgnoreCase(name);
        } catch (Exception e) {
            return null;
        }
    }

    /** True when a machineKey element is present. The value is never read or returned. */
    public static boolean hasMachineKey(String body) {
        if (body == null) {
            return false;
        }
        String text = body.length() > MAX_BODY_CHARS ? body.substring(0, MAX_BODY_CHARS) : body;
        return MACHINE_KEY.matcher(text).find();
    }

    /**
     * Returns the structure of a configuration file without its secrets. The result holds only
     * element names, attribute names and setting names. It drops all other text.
     */
    public static String redactConfiguration(String body) {
        if (body == null) {
            return "";
        }
        String text = HIDDEN_SECTION.matcher(body).replaceAll("");
        StringBuilder out = new StringBuilder();
        Matcher tag = TAG_START.matcher(text);
        int from = 0;
        while (from < text.length() && tag.find(from)) {
            from = appendTag(text, tag, out);
        }
        return out.toString();
    }

    // Writes one redacted tag. Returns the position after the text that it used.
    private static int appendTag(String text, Matcher tag, StringBuilder out) {
        String name = tag.group(2);
        boolean machineKey = "machineKey".equalsIgnoreCase(name);
        StringBuilder safe = new StringBuilder("<").append(tag.group(1)).append(name);
        Matcher attribute = ATTRIBUTE.matcher(text);
        int position = tag.end();
        while (attribute.region(position, text.length()).lookingAt()) {
            String key = attribute.group(1);
            String value = NAME_ATTRIBUTES.contains(key.toLowerCase(Locale.ROOT))
                    ? attribute.group(2) : "\"[redacted]\"";
            safe.append(' ').append(key).append('=').append(value);
            position = attribute.end();
        }
        Matcher end = TAG_END.matcher(text).region(position, text.length());
        boolean closed = end.lookingAt();
        if (machineKey && !"/".equals(tag.group(1))) {
            out.append("<machineKey redacted=\"true\"/>\n");
        } else {
            // A tag without an end is cut off. Close it, so the output stays readable.
            out.append(safe).append(closed ? end.group(1) : "").append(">\n");
        }
        return closed ? end.end() : position;
    }

    // True when the body can hold configuration secrets.
    private static boolean holdsSecrets(String body) {
        return looksLikeWebConfig(body).matched()
                || hasMachineKey(body)
                || body.toLowerCase(Locale.ROOT).contains("<connectionstrings");
    }

    /**
     * Returns a copy of a probe response that is safe to store. It hides all configuration values.
     * The copy keeps the exact request target.
     */
    public static HttpMessage sanitizeForAlert(HttpMessage attack) {
        HttpMessage copy = new HttpMessage(attack);
        restoreTarget(attack, copy);
        String body = copy.getResponseBody().toString();
        if (holdsSecrets(body)) {
            copy.getResponseBody().setBody(redactConfiguration(body));
            copy.getResponseHeader().setContentLength(copy.getResponseBody().length());
        }
        return copy;
    }

    // A message copy parses the request line again. That encodes the backslashes.
    private static void restoreTarget(HttpMessage source, HttpMessage copy) {
        URI uri = source.getRequestHeader().getURI();
        if (uri instanceof ExactRequestUri) {
            try {
                copy.getRequestHeader().setURI(uri);
            } catch (URIException e) {
                // The copy keeps the encoded target. The alert text states the sent line.
                Diagnostics.recordFailure("Could not restore the request target: " + e.getMessage());
            }
        }
    }

    /** Returns the configuration match of a response, requiring an HTTP 200 response. */
    public static ConfigMatch inspectResponse(HttpMessage msg) {
        if (msg == null || status(msg) != 200) {
            return ConfigMatch.NONE;
        }
        return looksLikeWebConfig(body(msg));
    }

    /**
     * Decides whether the crafted request disclosed web.config when the direct control request did
     * not.
     */
    public static Finding evaluate(HttpMessage control, HttpMessage attack) {
        int controlStatus = status(control);
        int attackStatus = status(attack);
        if (controlStatus == 200 && looksLikeWebConfig(body(control)).matched()) {
            // The file is already public; this is not a path-equivalence bypass.
            return Finding.none(controlStatus, attackStatus);
        }
        if (attackStatus != 200) {
            return Finding.none(controlStatus, attackStatus);
        }
        String attackBody = body(attack);
        ConfigMatch match = looksLikeWebConfig(attackBody);
        if (!match.matched()) {
            return Finding.none(controlStatus, attackStatus);
        }
        return new Finding(
                true,
                match.confidence(),
                controlStatus,
                attackStatus,
                hasMachineKey(attackBody),
                match.marker());
    }

    private static int status(HttpMessage msg) {
        if (msg == null || msg.getResponseHeader() == null) {
            return 0;
        }
        return msg.getResponseHeader().getStatusCode();
    }

    private static String body(HttpMessage msg) {
        if (msg == null || msg.getResponseBody() == null) {
            return "";
        }
        return msg.getResponseBody().toString();
    }

    /** Sends an anonymous request using the scan settings and reports it to the scan. */
    public static void send(AbstractPlugin plugin, HostProcess parent, HttpMessage msg)
            throws IOException {
        applyScanSettings(plugin, parent, msg);
        sendMessage(msg);
        if (parent != null) {
            // The scan keeps this record. Give it the redacted copy.
            parent.notifyNewMessage(plugin, sanitizeForAlert(msg));
        }
    }

    /** Sends one prepared request. Visible for wire tests. */
    @SuppressWarnings("deprecation")
    public static void sendMessage(HttpMessage msg) throws IOException {
        URI uri = msg.getRequestHeader().getURI();
        if (!(uri instanceof ExactRequestUri exact)) {
            throw new IOException("Request target is not exact");
        }
        String host;
        try {
            host = msg.getRequestHeader().getHostName();
        } catch (RuntimeException e) {
            host = "";
        }
        RawGetMethod method;
        try {
            method = new RawGetMethod(exact);
            for (HttpHeaderField field : msg.getRequestHeader().getHeaders()) {
                method.addRequestHeader(field.getName(), field.getValue());
            }
        } catch (URIException e) {
            Diagnostics.requestFailed();
            Diagnostics.recordFailure(host + ": " + e.getMessage());
            throw new IOException("Could not build request: " + e.getMessage(), e);
        }
        method.setRequestHeader(HttpHeader.CONNECTION, HttpHeader._CLOSE);
        method.setFollowRedirects(false);
        long start = System.currentTimeMillis();
        msg.setTimeSentMillis(start);
        try {
            Diagnostics.requestSent();
            HttpSender sender = new HttpSender(HttpSender.ACTIVE_SCANNER_INITIATOR);
            sender.setUseCookies(false);
            sender.setUser(null);
            sender.executeMethod(method, new HttpState());
            populateResponse(msg, method);
        } catch (IOException | RuntimeException e) {
            Diagnostics.requestFailed();
            Diagnostics.recordFailure(host + " GET " + uri + ": " + e.getMessage());
            throw e;
        } finally {
            msg.setTimeElapsedMillis((int) Math.min(
                    Integer.MAX_VALUE, System.currentTimeMillis() - start));
            method.releaseConnection();
        }
    }

    private static void populateResponse(HttpMessage msg, GetMethod method) throws IOException {
        StatusLine statusLine = method.getStatusLine();
        if (statusLine == null) {
            throw new IOException("No HTTP response status line");
        }
        StringBuilder header = new StringBuilder();
        header.append(statusLine.toString()).append("\r\n");
        for (Header h : method.getResponseHeaders()) {
            header.append(h.getName()).append(": ").append(h.getValue()).append("\r\n");
        }
        header.append("\r\n");
        msg.setResponseHeader(header.toString());
        // Commons HttpClient already decoded the chunked stream; do not keep the framing header.
        msg.getResponseHeader().setHeader(HttpHeader.TRANSFER_ENCODING, null);
        msg.setResponseFromTargetHost(true);
        byte[] body = method.getResponseBody();
        if (body != null && body.length > 0) {
            msg.setResponseBody(body);
        } else {
            msg.setResponseBody("");
        }
    }

    /** A GET whose URI is kept raw; HttpMethodBase#getURI would otherwise reject the backslashes. */
    private static final class RawGetMethod extends GetMethod {

        private static final long serialVersionUID = 1L;
        private final URI rawUri;

        RawGetMethod(ExactRequestUri uri) throws URIException {
            super();
            this.rawUri = uri;
            setURI(uri);
        }

        @Override
        public URI getURI() {
            return rawUri;
        }
    }

    @SuppressWarnings("removal")
    private static void applyScanSettings(AbstractPlugin plugin, HostProcess parent,
            HttpMessage msg) throws IOException {
        ScannerParam param = parent == null ? null : parent.getScannerParam();
        if (plugin != null && param != null && param.isInjectPluginIdInHeader()) {
            msg.getRequestHeader().setHeader(HttpHeader.X_ZAP_SCAN_ID,
                    Integer.toString(plugin.getId()));
        }
        int delay = plugin == null ? 0 : plugin.getDelayInMs();
        if (delay > 0) {
            try {
                Thread.sleep(delay);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("Scan delay interrupted", e);
            }
        }
    }

    /** A URI that keeps a raw request target exactly as supplied. */
    private static final class ExactRequestUri extends URI {

        private static final long serialVersionUID = 1L;

        private final String absolute;
        private final String rawPath;
        private final String rawQuery;

        ExactRequestUri(String scheme, String host, int port, String rawPath, String rawQuery)
                throws URIException {
            super(authority(scheme, host, port) + "/", true);
            this.rawPath = rawPath == null || rawPath.isEmpty() ? "/" : rawPath;
            this.rawQuery = rawQuery;
            this.absolute = authority(scheme, host, port) + this.rawPath
                    + (rawQuery == null || rawQuery.isEmpty() ? "" : "?" + rawQuery);
        }

        private static String authority(String scheme, String host, int port) {
            String h = host == null ? "" : host;
            if (h.indexOf(':') >= 0 && !h.startsWith("[")) {
                h = "[" + h + "]";
            }
            return scheme + "://" + h + (port > 0 ? ":" + port : "");
        }

        private String pathQuery() {
            return rawPath + (rawQuery == null || rawQuery.isEmpty() ? "" : "?" + rawQuery);
        }

        @Override
        public String toString() {
            return absolute;
        }

        @Override
        public String getPath() {
            return rawPath;
        }

        @Override
        public String getEscapedPath() {
            return rawPath;
        }

        @Override
        public char[] getRawPath() {
            return rawPath.toCharArray();
        }

        @Override
        public String getQuery() {
            return rawQuery;
        }

        @Override
        public String getEscapedQuery() {
            return rawQuery;
        }

        @Override
        public char[] getRawQuery() {
            return rawQuery == null ? null : rawQuery.toCharArray();
        }

        @Override
        public char[] getRawPathQuery() {
            return pathQuery().toCharArray();
        }

        @Override
        public String getEscapedPathQuery() {
            return pathQuery();
        }

        @Override
        public String getPathQuery() {
            return pathQuery();
        }
    }
}
