package tn.supcom.traceit.audit;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;

/** One line of the off-database file: seq;hashHex;ts;kid;signatureBase64. */
public record Checkpoint(long seq, String hashHex, String ts, String kid, byte[] signature) {

    /** Already canonical JSON (RFC 8785): keys sorted, no spaces, only hex/ISO strings and an integer. */
    public byte[] payload() {
        return ("{\"hash\":\"" + hashHex + "\",\"seq\":" + seq + ",\"ts\":\"" + ts + "\"}")
                .getBytes(StandardCharsets.UTF_8);
    }

    public String toLine() {
        return seq + ";" + hashHex + ";" + ts + ";" + kid + ";" + Base64.getEncoder().encodeToString(signature);
    }

    public static Checkpoint parse(String line) {
        String[] p = line.split(";", -1);
        if (p.length != 5) throw new IllegalArgumentException("bad checkpoint line");
        HexFormat.of().parseHex(p[1]);   // validates
        return new Checkpoint(Long.parseLong(p[0]), p[1], p[2], p[3], Base64.getDecoder().decode(p[4]));
    }
}
