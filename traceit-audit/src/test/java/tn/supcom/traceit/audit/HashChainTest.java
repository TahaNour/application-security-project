package tn.supcom.traceit.audit;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Instant;
import java.util.Arrays;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class HashChainTest {
    static final UUID CID = UUID.fromString("00000000-0000-4000-8000-000000000001");

    byte[] h(String actor, String action, String target, String result, String ip) {
        return HashChain.compute(HashChain.GENESIS, 1_700_000_000_123_456L, actor, action, target, result, ip, CID);
    }

    @Test void genesisIsThirtyTwoZeroBytes() {
        assertArrayEquals(new byte[32], HashChain.GENESIS);
    }

    @Test void deterministic() {
        assertArrayEquals(h("a", "LOGIN", "t", "OK", "10.0.0.1"), h("a", "LOGIN", "t", "OK", "10.0.0.1"));
    }

    @Test void everyFieldMatters() {
        byte[] base = h("a", "LOGIN", "t", "OK", "10.0.0.1");
        assertFalse(Arrays.equals(base, h("b", "LOGIN", "t", "OK", "10.0.0.1")));
        assertFalse(Arrays.equals(base, h("a", "LOGOUT", "t", "OK", "10.0.0.1")));
        assertFalse(Arrays.equals(base, h("a", "LOGIN", "u", "OK", "10.0.0.1")));
        assertFalse(Arrays.equals(base, h("a", "LOGIN", "t", "FAIL", "10.0.0.1")));
        assertFalse(Arrays.equals(base, h("a", "LOGIN", "t", "OK", "10.0.0.2")));
        assertFalse(Arrays.equals(base, HashChain.compute(HashChain.GENESIS, 1_700_000_000_123_457L,
                "a", "LOGIN", "t", "OK", "10.0.0.1", CID)));
        assertFalse(Arrays.equals(base, HashChain.compute(new byte[32], 1_700_000_000_123_456L,
                "a", "LOGIN", "t", "OK", "10.0.0.1", UUID.randomUUID())));
    }

    @Test void fieldBoundariesAreUnambiguous() {
        assertFalse(Arrays.equals(h("ab", "c", "t", "OK", null), h("a", "bc", "t", "OK", null)));
    }

    @Test void nullTargetDiffersFromEmptyTarget() {
        assertFalse(Arrays.equals(h("a", "x", null, "OK", null), h("a", "x", "", "OK", null)));
    }

    @Test void timestampIsWholeMicroseconds() {
        Instant i = Instant.parse("2026-12-06T10:15:30.123456789Z");
        long m = HashChain.micros(i);
        assertEquals(Instant.parse("2026-12-06T10:15:30.123456Z"), HashChain.fromMicros(m));
    }

    @Test void ipv6SpellingsAgree() {
        assertArrayEquals(h("a", "x", "t", "OK", "::1"), h("a", "x", "t", "OK", "0:0:0:0:0:0:0:1"));
        assertArrayEquals(h("a", "x", "t", "OK", "2001:DB8::1"), h("a", "x", "t", "OK", "2001:db8::1"));
    }

    @Test void invalidIpIsTreatedAsAbsentAndNeverResolved() {
        long t0 = System.nanoTime();
        assertNull(HashChain.ipBytes("evil.example.com"));
        assertNull(HashChain.ipBytes("1.2.3.400"));
        assertNull(HashChain.ipBytes("abc"));
        assertNull(HashChain.ipBytes("1.2.3"));
        assertNull(HashChain.ipBytes("::1%eth0"));
        assertTrue((System.nanoTime() - t0) < 500_000_000L, "must not do DNS");
        assertArrayEquals(h("a", "x", "t", "OK", null), h("a", "x", "t", "OK", "not an ip"));
    }
}
