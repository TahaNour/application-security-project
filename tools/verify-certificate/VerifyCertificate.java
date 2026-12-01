import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Independent, offline verification of a TraceIT ownership certificate (SEC-NREP-01).
 *
 * Needs only a JDK (17 or later), no TraceIT code and no network:
 *
 *   java VerifyCertificate.java certificate.json public-key.pem
 *
 * It recomputes the RFC 8785 canonical form of the "certificate" object, checks that the
 * kid matches the given public key, and verifies the Ed25519 signature.
 * Exit code 0 = VALID, 1 = INVALID, 2 = usage or I/O error.
 *
 * This file deliberately re-implements the little it needs (a JSON reader for flat
 * string objects and JCS string escaping) instead of reusing the server code: a
 * verifier that shares the signer's code would share its bugs.
 */
public class VerifyCertificate {

    private static final Set<String> FIELDS = Set.of("visualId", "sha256", "organisationId", "timestamp", "kid");
    private static final byte[] X509_PREFIX = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};

    public static void main(String[] args) {
        if (args.length != 2) {
            System.err.println("usage: java VerifyCertificate.java <certificate.json> <public-key.pem>");
            System.exit(2);
        }
        String json;
        String pem;
        try {
            json = Files.readString(Path.of(args[0]), StandardCharsets.UTF_8);
            pem = Files.readString(Path.of(args[1]), StandardCharsets.US_ASCII);
        } catch (Exception e) {
            System.err.println("cannot read the input files: " + e.getMessage());
            System.exit(2);
            return;
        }
        try {
            Map<String, Object> root = new Reader(json).document();
            if (root.size() != 2 || !(root.get("certificate") instanceof Map<?, ?> rawCert)
                    || !(root.get("signature") instanceof String signatureText)) {
                invalid("the file must contain exactly 'certificate' and 'signature'");
                return;
            }
            Map<String, String> certificate = new TreeMap<>(); // sorted by UTF-16 code units
            for (Map.Entry<?, ?> e : rawCert.entrySet()) {
                if (!(e.getValue() instanceof String value)) {
                    invalid("certificate field '" + e.getKey() + "' is not a string");
                    return;
                }
                certificate.put((String) e.getKey(), value);
            }
            if (!certificate.keySet().equals(FIELDS)) {
                invalid("certificate fields must be exactly " + FIELDS);
                return;
            }
            PublicKey key = readPublicKey(pem);
            String expectedKid = kid(key);
            if (!expectedKid.equals(certificate.get("kid"))) {
                invalid("the certificate was signed by key " + certificate.get("kid")
                        + ", the given public key is " + expectedKid);
                return;
            }
            byte[] canonical = canonical(certificate).getBytes(StandardCharsets.UTF_8);
            byte[] signature = Base64.getUrlDecoder().decode(signatureText);
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(canonical);
            if (signature.length != 64 || !verifier.verify(signature)) {
                invalid("the signature does not match the certificate");
                return;
            }
            System.out.println("VALID");
            certificate.forEach((k, v) -> System.out.println("  " + k + " = " + v));
            System.exit(0);
        } catch (Exception e) {
            invalid("malformed input (" + e.getClass().getSimpleName() + ")");
        }
    }

    private static void invalid(String reason) {
        System.out.println("INVALID: " + reason);
        System.exit(1);
    }

    /** RFC 8785 for a flat object of strings: sorted names, no spaces, minimal escaping. */
    static String canonical(Map<String, String> sorted) {
        StringBuilder out = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, String> e : sorted.entrySet()) {
            if (!first) {
                out.append(',');
            }
            first = false;
            string(e.getKey(), out);
            out.append(':');
            string(e.getValue(), out);
        }
        return out.append('}').toString();
    }

    private static void string(String s, StringBuilder out) {
        out.append('"');
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> out.append(c < 0x20 ? String.format("\\u%04x", (int) c) : String.valueOf(c));
            }
        }
        out.append('"');
    }

    static PublicKey readPublicKey(String pem) throws Exception {
        String b64 = pem.replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "").replaceAll("\\s", "");
        return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(b64)));
    }

    /** Same definition as the server: "ed25519-" + base64url(SHA-256(raw key))[0..12 bytes]. */
    static String kid(PublicKey key) throws Exception {
        byte[] encoded = key.getEncoded();
        if (encoded.length != 44 || !Arrays.equals(Arrays.copyOf(encoded, 12), X509_PREFIX)) {
            throw new IllegalArgumentException("not an Ed25519 key");
        }
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(Arrays.copyOfRange(encoded, 12, 44));
        return "ed25519-" + Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOf(digest, 12));
    }

    /** Minimal strict JSON reader: objects and strings only (enough for a certificate). */
    private static final class Reader {
        private final String s;
        private int pos;

        Reader(String s) {
            this.s = s;
        }

        Map<String, Object> document() {
            ws();
            Map<String, Object> root = object(0);
            ws();
            if (pos != s.length()) {
                throw new IllegalArgumentException("trailing data");
            }
            return root;
        }

        private Map<String, Object> object(int depth) {
            if (depth > 2) {
                throw new IllegalArgumentException("too deep");
            }
            expect('{');
            Map<String, Object> map = new LinkedHashMap<>();
            ws();
            if (peek() == '}') {
                pos++;
                return map;
            }
            while (true) {
                ws();
                String name = string();
                ws();
                expect(':');
                ws();
                Object value = peek() == '{' ? object(depth + 1) : string();
                if (map.put(name, value) != null) {
                    throw new IllegalArgumentException("duplicate name");
                }
                ws();
                char c = s.charAt(pos++);
                if (c == '}') {
                    return map;
                }
                if (c != ',') {
                    throw new IllegalArgumentException("',' expected");
                }
            }
        }

        private String string() {
            expect('"');
            StringBuilder out = new StringBuilder();
            while (true) {
                char c = s.charAt(pos++);
                if (c == '"') {
                    return out.toString();
                }
                if (c < 0x20) {
                    throw new IllegalArgumentException("control character");
                }
                if (c != '\\') {
                    out.append(c);
                    continue;
                }
                char e = s.charAt(pos++);
                switch (e) {
                    case '"', '\\', '/' -> out.append(e);
                    case 'b' -> out.append('\b');
                    case 'f' -> out.append('\f');
                    case 'n' -> out.append('\n');
                    case 'r' -> out.append('\r');
                    case 't' -> out.append('\t');
                    case 'u' -> {
                        out.append((char) Integer.parseInt(s.substring(pos, pos + 4), 16));
                        pos += 4;
                    }
                    default -> throw new IllegalArgumentException("bad escape");
                }
            }
        }

        private void ws() {
            while (pos < s.length() && " \t\r\n".indexOf(s.charAt(pos)) >= 0) {
                pos++;
            }
        }

        private char peek() {
            return pos < s.length() ? s.charAt(pos) : '\0';
        }

        private void expect(char c) {
            if (pos >= s.length() || s.charAt(pos++) != c) {
                throw new IllegalArgumentException("'" + c + "' expected");
            }
        }
    }
}
