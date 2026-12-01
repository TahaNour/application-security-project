package tn.supcom.traceit.crypto.signing;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** RFC 8785 examples and number serialization vectors. */
class JcsTest {

    @Test
    void rfc8785Section322Example() {
        String input = """
                {
                  "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
                  "string": "\\u20ac$\\u000F\\u000aA'\\u0042\\u0022\\u005c\\\\\\"\\/",
                  "literals": [null, true, false]
                }""";
        String expected = "{\"literals\":[null,true,false],\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-27],"
                + "\"string\":\"€$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"}";
        assertEquals(expected, Jcs.canonicalize(input));
    }

    @Test
    void rfc8785Section323PropertySorting() {
        String input = """
                {
                  "\\u20ac": "Euro Sign",
                  "\\r": "Carriage Return",
                  "\\ufb33": "Hebrew Letter Dalet With Dagesh",
                  "1": "One",
                  "\\ud83d\\ude00": "Emoji: Grinning Face",
                  "\\u0080": "Control",
                  "\\u00f6": "Latin Small Letter O With Diaeresis"
                }""";
        String expected = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\","
                + "\"ö\":\"Latin Small Letter O With Diaeresis\",\"€\":\"Euro Sign\","
                + "\"\uD83D\uDE00\":\"Emoji: Grinning Face\",\"\uFB33\":\"Hebrew Letter Dalet With Dagesh\"}";
        assertEquals(expected, Jcs.canonicalize(input));
    }

    /** IEEE 754 bit patterns and their ECMAScript form (cross-checked with Python's repr). */
    @ParameterizedTest
    @CsvSource({
            "0000000000000000, 0",
            "8000000000000000, 0",
            "0000000000000001, 5e-324",
            "8000000000000001, -5e-324",
            "7fefffffffffffff, 1.7976931348623157e+308",
            "4340000000000000, 9007199254740992",
            "4430000000000000, 295147905179352830000",
            "44b52d02c7e14af5, 9.999999999999997e+22",
            "44b52d02c7e14af6, 1e+23",
            "3eb0c6f7a0b5ed8d, 0.000001",
            "3eb0c6f7a0b5ed8c, 9.999999999999997e-7",
            "41b3de4355555555, 333333333.3333333",
            "41b3de4355555556, 333333333.3333334",
            "41b3de4355555557, 333333333.33333343",
            "444b1ae4d6e2ef50, 1e+21",
            "444b1ae4d6e2ef4f, 999999999999999900000",
            "4415af1d78b58c40, 100000000000000000000",
            "4415af1d78b58c3f, 99999999999999980000",
            "c50e3c5fef1c3a2b, -4.569110780976036e+24"
    })
    void numbers(String bits, String expected) {
        assertEquals(expected, Jcs.number(Double.longBitsToDouble(Long.parseUnsignedLong(bits, 16))));
    }

    @Test
    void sameDataInAnotherOrderGivesTheSameBytes() {
        String a = "{\"b\": 1, \"a\": {\"y\": \"é\", \"x\": [3, 2]}}";
        String b = "{ \"a\" : { \"x\" : [ 3 , 2 ] , \"y\" : \"\\u00e9\" } , \"b\" : 1.0 }";
        assertEquals(Jcs.canonicalize(a), Jcs.canonicalize(b));
        assertEquals("{\"a\":{\"x\":[3,2],\"y\":\"é\"},\"b\":1}", Jcs.canonicalize(a));
        assertEquals(Jcs.canonicalize(a), Jcs.serialize(Map.of("b", 1, "a", Map.of("y", "é", "x", List.of(3L, 2)))));
    }

    @Test
    void strictParsing() {
        assertThrows(IllegalArgumentException.class, () -> Jcs.parse("{\"a\":1,\"a\":2}"), "duplicate name");
        assertThrows(IllegalArgumentException.class, () -> Jcs.parse("\"\\ud800\""), "lone surrogate");
        assertThrows(IllegalArgumentException.class, () -> Jcs.parse("{} x"), "trailing data");
        assertThrows(IllegalArgumentException.class, () -> Jcs.parse("NaN"));
        assertThrows(IllegalArgumentException.class, () -> Jcs.parse("1e400"), "infinite");
        assertThrows(IllegalArgumentException.class, () -> Jcs.parse("01"));
        assertThrows(IllegalArgumentException.class, () -> Jcs.parse("\"a\nb\""), "raw control character");
        assertThrows(IllegalArgumentException.class, () -> Jcs.parse("[".repeat(100) + "]".repeat(100)), "too deep");
        assertThrows(IllegalArgumentException.class, () -> Jcs.number(Double.NaN));
    }
}
