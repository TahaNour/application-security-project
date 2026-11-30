package tn.supcom.traceit.crypto;

import jakarta.enterprise.context.ApplicationScoped;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.concurrent.ConcurrentHashMap;

/**
 * TEMPORARY, DEVELOPMENT ONLY implementation of {@link KeyService}.
 *
 * Keys are random and live in memory: they are lost at every restart, so anything
 * encrypted with them cannot be read afterwards. The professor's mail asks to get
 * rid of in-memory key providers, so this class MUST be replaced by the Elytron
 * credential store implementation (task A-S1.4) and then deleted.
 */
@ApplicationScoped
public class DevKeyService implements KeyService {

    private static final String HMAC = "HmacSHA256";

    private final ConcurrentHashMap<String, byte[]> secrets = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();

    @Override
    public byte[] secret(String alias) {
        return secrets.computeIfAbsent(alias, a -> {
            byte[] key = new byte[32];
            random.nextBytes(key);
            return key;
        }).clone();
    }

    /** HKDF-SHA256 (RFC 5869) with a 32-byte output (a single expand block). */
    @Override
    public byte[] derive(String purpose, byte[] context) {
        byte[] ikm = secret("hkdf-master");
        byte[] prk = hmac(new byte[32], ikm);                       // extract, zero salt
        byte[] label = purpose.getBytes(StandardCharsets.UTF_8);
        byte[] info = new byte[label.length + 1 + context.length + 1];
        System.arraycopy(label, 0, info, 0, label.length);          // info = label || 0x00 || context
        System.arraycopy(context, 0, info, label.length + 1, context.length);
        info[info.length - 1] = 0x01;                               // expand counter T(1)
        return hmac(prk, info);
    }

    private static byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance(HMAC);
            mac.init(new SecretKeySpec(key, HMAC));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 is not available", e);
        }
    }
}
