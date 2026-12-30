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

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

/**
 * Input-transformation probes derived from ActiveScan++'s SuspectTransform checks: quote
 * consumption, arithmetic/template evaluation, and parser-specific Unicode/encoding behaviour.
 */
public final class TransformationSupport {

    public record Probe(String id, String name, byte[] payload, List<String> expected) {
        public static Probe of(String id, String name, String payload, String... expected) {
            return new Probe(id, name, payload.getBytes(StandardCharsets.UTF_8), List.of(expected));
        }
    }

    public record Check(String id, String name, int minStrength, Function<String, Probe> builder) {}

    private TransformationSupport() {}

    private static String anchors() {
        return Support.randomString(6);
    }

    private static Probe quoteConsumption() {
        String left = anchors();
        String right = anchors();
        return Probe.of(
                "quote-consumption",
                "quote consumption",
                left + "''" + right,
                left + "'" + right);
    }

    private static Probe arithmetic() {
        int x = Support.randomInt(99, 9999);
        int y = Support.randomInt(99, 9999);
        return Probe.of(
                "arithmetic",
                "arithmetic evaluation",
                x + "*" + y,
                String.valueOf((long) x * y));
    }

    private static Probe expression() {
        int x = Support.randomInt(99, 9999);
        int y = Support.randomInt(99, 9999);
        return Probe.of(
                "expression",
                "expression evaluation",
                "${" + x + "*" + y + "}",
                String.valueOf((long) x * y));
    }

    private static Probe altExpression() {
        int x = Support.randomInt(99, 9999);
        int y = Support.randomInt(99, 9999);
        return Probe.of(
                "el",
                "EL evaluation",
                "%{" + x + "*" + y + "}",
                String.valueOf((long) x * y));
    }

    private static Probe razorExpression() {
        int x = Support.randomInt(99, 9999);
        int y = Support.randomInt(99, 9999);
        return Probe.of(
                "template",
                "template evaluation",
                "@(" + x + "*" + y + ")",
                String.valueOf((long) x * y));
    }

    private static Probe unicodeNormalisation() {
        String left = anchors();
        String right = anchors();
        return Probe.of(
                "unicode-normalisation",
                "unicode normalisation",
                left + "\u212a" + right,
                left + "K" + right);
    }

    private static Probe urlDecodeError() {
        String left = anchors();
        String right = anchors();
        return Probe.of(
                "url-decode-error",
                "url decoding error",
                left + "\u0391" + right,
                left + "N\u0011" + right);
    }

    private static Probe unicodeByteTruncation() {
        String left = anchors();
        String right = anchors();
        return Probe.of(
                "unicode-byte-truncation",
                "unicode byte truncation",
                left + "\ucf7b" + right,
                left + "{" + right);
    }

    private static Probe unicodeCaseConversion() {
        String left = anchors();
        String right = anchors();
        return Probe.of(
                "unicode-case-conversion",
                "unicode case conversion",
                left + "\u0131" + right,
                left + "I" + right);
    }

    private static Probe unicodeCombiningDiacritic() {
        String right = anchors();
        return Probe.of(
                "unicode-combining-diacritic",
                "unicode combining diacritic",
                "\u0338" + right,
                "\u226f" + right);
    }

    private static Probe legacyUrlDecode() {
        String left = anchors();
        String right = anchors();
        return Probe.of(
                "legacy-url-decode",
                "legacy url decoding",
                left + "%ff" + right,
                left + "\u00ff" + right);
    }

    private static Probe surrogateReplacement() {
        String left = anchors();
        String right = anchors();
        // A lone surrogate cannot survive a UTF-8 round trip in Java, so the probe uses the
        // percent-encoded WTF-8 form; the caller also checks that the expected value is not in
        // the wire payload, preventing self-reflection false positives.
        return Probe.of(
                "surrogate-replacement",
                "surrogate character replacement",
                left + "%ED%B0%AA" + right,
                left + "?" + right);
    }

    private static Probe unicodeBitwiseOverflow() {
        String left = anchors();
        String right = anchors();
        return Probe.of(
                "unicode-bitwise-overflow",
                "unicode bitwise overflow",
                left + "\u8336" + right,
                left + "6" + right);
    }

    private static Probe unicodeSpaceConversion() {
        String left = anchors();
        String right = anchors();
        return Probe.of(
                "unicode-space-conversion",
                "unicode space conversion",
                left + "\u2000" + right,
                left + " " + right,
                left + right);
    }

    private static final List<Check> CHECKS =
            List.of(
                    new Check("quote-consumption", "quote consumption", 0, b -> quoteConsumption()),
                    new Check("arithmetic", "arithmetic evaluation", 0, b -> arithmetic()),
                    new Check("expression", "expression evaluation", 0, b -> expression()),
                    new Check("template", "template evaluation", 0, b -> razorExpression()),
                    new Check("el", "EL evaluation", 0, b -> altExpression()),
                    new Check(
                            "unicode-normalisation",
                            "unicode normalisation",
                            0,
                            b -> unicodeNormalisation()),
                    new Check(
                            "unicode-byte-truncation",
                            "unicode byte truncation",
                            0,
                            b -> unicodeByteTruncation()),
                    new Check(
                            "legacy-url-decode",
                            "legacy url decoding",
                            1,
                            b -> legacyUrlDecode()),
                    new Check(
                            "unicode-case-conversion",
                            "unicode case conversion",
                            1,
                            b -> unicodeCaseConversion()),
                    new Check(
                            "unicode-bitwise-overflow",
                            "unicode bitwise overflow",
                            1,
                            b -> unicodeBitwiseOverflow()),
                    new Check(
                            "unicode-space-conversion",
                            "unicode space conversion",
                            1,
                            b -> unicodeSpaceConversion()),
                    new Check(
                            "unicode-combining-diacritic",
                            "unicode combining diacritic",
                            2,
                            b -> unicodeCombiningDiacritic()),
                    new Check(
                            "url-decode-error",
                            "url decoding error",
                            2,
                            b -> urlDecodeError()),
                    new Check(
                            "surrogate-replacement",
                            "surrogate character replacement",
                            2,
                            b -> surrogateReplacement()));

    public static List<Check> checksForStrength(int strengthOrdinal) {
        List<Check> out = new ArrayList<>();
        for (Check check : CHECKS) {
            if (strengthOrdinal >= check.minStrength()) {
                out.add(check);
            }
        }
        return out;
    }

    public static boolean isTransformation(
            String baselineBody, String attackBody, byte[] wirePayload, Probe probe) {
        if (baselineBody == null
                || attackBody == null
                || wirePayload == null
                || probe == null
                || probe.expected().isEmpty()) {
            return false;
        }
        String wire = new String(wirePayload, StandardCharsets.ISO_8859_1);
        for (String expected : probe.expected()) {
            if (expected.isEmpty()) {
                continue;
            }
            if (baselineBody.contains(expected)) {
                continue;
            }
            if (wire.contains(expected)) {
                continue;
            }
            if (attackBody.contains(expected)) {
                return true;
            }
        }
        return false;
    }
}
