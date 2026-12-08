package tn.supcom.traceit.audit;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.UUID;

/**
 * hash = SHA-256( domain || prev_hash || canonical(ts, actor, action, target, result, ip, correlationId) ).
 *
 * Canonical form (what makes verification reproducible):
 *  - every string is length-prefixed, so ("ab","c") and ("a","bc") hash differently;
 *  - null and empty string are different (presence byte);
 *  - ts is whole MICROseconds since the epoch: PostgreSQL stores microseconds, Instant has nanos;
 *  - the IP is hashed as raw address bytes, not as text, so "::1" and "0:0:0:0:0:0:0:1" agree.
 */
public final class HashChain {
    public static final int HASH_LEN = 32;
    /** First link: 32 zero bytes. */
    public static final byte[] GENESIS = new byte[HASH_LEN];
    private static final byte[] DOMAIN = "traceit-audit-v1".getBytes(StandardCharsets.UTF_8);

    private HashChain() {}

    public static byte[] compute(byte[] prev, long tsMicros, String actor, String action,
                                 String target, String result, String ip, UUID correlationId) {
        if (prev == null || prev.length != HASH_LEN) {
            throw new IllegalArgumentException("prev_hash must be 32 bytes");
        }
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream(256);
            DataOutputStream out = new DataOutputStream(bos);
            out.write(DOMAIN);
            out.write(prev);
            out.writeLong(tsMicros);
            writeString(out, actor);
            writeString(out, action);
            writeString(out, target);
            writeString(out, result);
            writeBytes(out, ipBytes(ip));
            out.writeLong(correlationId.getMostSignificantBits());
            out.writeLong(correlationId.getLeastSignificantBits());
            return MessageDigest.getInstance("SHA-256").digest(bos.toByteArray());
        } catch (IOException | NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static long micros(Instant i) {
        return Math.addExact(Math.multiplyExact(i.getEpochSecond(), 1_000_000L), i.getNano() / 1_000);
    }

    public static Instant fromMicros(long micros) {
        return Instant.ofEpochSecond(Math.floorDiv(micros, 1_000_000L),
                Math.floorMod(micros, 1_000_000L) * 1_000L);
    }

    /**
     * Raw bytes of an IP literal, or null if absent/invalid. Never performs a DNS lookup:
     * IPv4 is parsed by hand, and only strings containing ':' reach InetAddress.
     */
    public static byte[] ipBytes(String ip) {
        if (ip == null) return null;
        String s = ip.trim();
        if (s.isEmpty() || s.length() > 45) return null;
        if (s.indexOf(':') < 0) {
            String[] p = s.split("\\.", -1);
            if (p.length != 4) return null;
            byte[] b = new byte[4];
            for (int i = 0; i < 4; i++) {
                if (p[i].isEmpty() || p[i].length() > 3 || !p[i].chars().allMatch(c -> c >= '0' && c <= '9')) return null;
                int v = Integer.parseInt(p[i]);
                if (v > 255) return null;
                b[i] = (byte) v;
            }
            return b;
        }
        if (!s.chars().allMatch(c -> (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                || (c >= 'A' && c <= 'F') || c == ':' || c == '.')) return null;
        try {
            return InetAddress.getByName(s).getAddress();   // literal with ':' => no DNS
        } catch (UnknownHostException e) {
            return null;
        }
    }

    private static void writeString(DataOutputStream out, String s) throws IOException {
        writeBytes(out, s == null ? null : s.getBytes(StandardCharsets.UTF_8));
    }

    private static void writeBytes(DataOutputStream out, byte[] b) throws IOException {
        if (b == null) {
            out.writeByte(0);
        } else {
            out.writeByte(1);
            out.writeInt(b.length);
            out.write(b);
        }
    }
}
