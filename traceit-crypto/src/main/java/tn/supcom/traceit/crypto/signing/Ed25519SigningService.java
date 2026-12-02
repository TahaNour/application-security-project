package tn.supcom.traceit.crypto.signing;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tn.supcom.traceit.crypto.KeyService;
import tn.supcom.traceit.crypto.SigningService;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Ed25519 implementation of {@link SigningService} (C-S2.2, SEC-NREP-01, SEC-CRYP-06).
 *
 * <ul>
 *   <li>The private key is never in code or in the database: its 32-byte RFC 8032 seed is
 *       read from {@link KeyService} under the alias {@value #KEY_ALIAS} (Elytron
 *       credential store in production) and the seed array is wiped right after use.</li>
 *   <li>Each public key has an identifier {@code kid} = "ed25519-" + the first 12 bytes of
 *       SHA-256(raw public key), base64url. It is written in every certificate, so a
 *       verifier knows which key to use.</li>
 *   <li>Rotation: retired public keys are registered with {@link #trust(PublicKey)} so
 *       that certificates signed before the rotation stay verifiable; only the current
 *       private key signs. An unknown {@code kid} is always refused.</li>
 *   <li>Ed25519 is deterministic (no per-signature random number, so no nonce reuse risk)
 *       and has no parameter to get wrong: no "alg" field, no curve choice.</li>
 * </ul>
 */
@ApplicationScoped
public class Ed25519SigningService implements SigningService {

    public static final String KEY_ALIAS = "ed25519-key";
    static final String ALGORITHM = "Ed25519";
    /** DER prefix of an X.509 SubjectPublicKeyInfo holding a raw Ed25519 key. */
    private static final byte[] X509_PREFIX = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};

    private PrivateKey privateKey;
    private PublicKey publicKey;
    private String kid;
    private final Map<String, PublicKey> trusted = new ConcurrentHashMap<>();

    /** For the CDI proxy only. */
    protected Ed25519SigningService() {
    }

    @Inject
    public Ed25519SigningService(KeyService keys) {
        byte[] seed = keys.secret(KEY_ALIAS);
        try {
            KeyPair pair = keyPairFromSeed(seed);
            this.privateKey = pair.getPrivate();
            this.publicKey = pair.getPublic();
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
        this.kid = kidOf(publicKey);
        trusted.put(kid, publicKey);
    }

    @Override
    public byte[] sign(byte[] canonicalJson) {
        Objects.requireNonNull(canonicalJson, "canonicalJson");
        try {
            Signature signature = Signature.getInstance(ALGORITHM);
            signature.initSign(privateKey);
            signature.update(canonicalJson);
            return signature.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Ed25519 signature failed", e);
        }
    }

    @Override
    public boolean verify(byte[] data, byte[] sig, String kid) {
        if (data == null || sig == null || kid == null || sig.length != 64) {
            return false;
        }
        PublicKey key = trusted.get(kid);
        if (key == null) {
            return false;
        }
        try {
            Signature signature = Signature.getInstance(ALGORITHM);
            signature.initVerify(key);
            signature.update(data);
            return signature.verify(sig);
        } catch (SignatureException e) {
            return false;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Ed25519 verification unavailable", e);
        }
    }

    /** Identifier of the key that signs now. */
    public String currentKid() {
        return kid;
    }

    /** Current public key, PEM encoded: what the offline verifier needs. */
    public String publicKeyPem() {
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(publicKey.getEncoded());
        return "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----\n";
    }

    /** Registers a retired public key (verification only) and returns its kid. */
    public String trust(PublicKey retired) {
        if (!ALGORITHM.equalsIgnoreCase(retired.getAlgorithm()) && !"EdDSA".equalsIgnoreCase(retired.getAlgorithm())) {
            throw new IllegalArgumentException("not an Ed25519 key");
        }
        String id = kidOf(retired);
        trusted.put(id, retired);
        return id;
    }

    /** "ed25519-" + base64url(SHA-256(raw 32-byte public key))[0..12 bytes]. */
    public static String kidOf(PublicKey key) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(raw(key));
            return "ed25519-" + Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOf(digest, 12));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    /** The 32-byte raw public key (RFC 8032 encoding). */
    public static byte[] raw(PublicKey key) {
        byte[] encoded = key.getEncoded();
        if (encoded.length != X509_PREFIX.length + 32
                || !Arrays.equals(Arrays.copyOf(encoded, X509_PREFIX.length), X509_PREFIX)) {
            throw new IllegalArgumentException("not an Ed25519 public key");
        }
        return Arrays.copyOfRange(encoded, X509_PREFIX.length, encoded.length);
    }

    /** Rebuilds a public key from its 32 raw bytes. */
    public static PublicKey publicKeyFromRaw(byte[] raw32) {
        if (raw32.length != 32) {
            throw new IllegalArgumentException("an Ed25519 public key has 32 bytes");
        }
        byte[] encoded = Arrays.copyOf(X509_PREFIX, X509_PREFIX.length + 32);
        System.arraycopy(raw32, 0, encoded, X509_PREFIX.length, 32);
        try {
            return KeyFactory.getInstance(ALGORITHM).generatePublic(new X509EncodedKeySpec(encoded));
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("invalid Ed25519 public key", e);
        }
    }

    /**
     * Rebuilds the key pair from the RFC 8032 seed. The JDK has no public API to derive
     * the public key from a private one, so the generator is fed the seed as its only
     * "random" input; the RFC 8032 test vector in the tests proves the result.
     */
    static KeyPair keyPairFromSeed(byte[] seed) {
        if (seed == null || seed.length != 32) {
            throw new IllegalStateException("alias " + KEY_ALIAS + " must hold a 32-byte Ed25519 seed");
        }
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM);
            SeedRandom random = new SeedRandom(seed);
            generator.initialize(NamedParameterSpec.ED25519, random);
            KeyPair pair = generator.generateKeyPair();
            random.wipe();
            return pair;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Ed25519 is not available", e);
        }
    }

    /** A SecureRandom that returns the seed once, then refuses to be used again. */
    private static final class SeedRandom extends SecureRandom {
        private final byte[] seed;
        private boolean used;

        SeedRandom(byte[] seed) {
            this.seed = seed.clone();
        }

        @Override
        public synchronized void nextBytes(byte[] bytes) {
            if (used || bytes.length != seed.length) {
                throw new IllegalStateException("unexpected use of the seed source");
            }
            System.arraycopy(seed, 0, bytes, 0, seed.length);
            used = true;
        }

        void wipe() {
            Arrays.fill(seed, (byte) 0);
        }
    }
}
