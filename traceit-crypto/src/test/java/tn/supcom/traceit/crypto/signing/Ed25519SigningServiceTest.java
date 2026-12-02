package tn.supcom.traceit.crypto.signing;

import org.junit.jupiter.api.Test;
import tn.supcom.traceit.crypto.KeyService;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class Ed25519SigningServiceTest {

    private static final HexFormat HEX = HexFormat.of();

    /** A KeyService that returns a fixed seed and remembers the array it handed out. */
    static final class FixedKeys implements KeyService {
        final byte[] seed;
        byte[] lastHandedOut;

        FixedKeys(byte[] seed) {
            this.seed = seed;
        }

        @Override
        public byte[] secret(String alias) {
            assertEquals(Ed25519SigningService.KEY_ALIAS, alias);
            lastHandedOut = seed.clone();
            return lastHandedOut;
        }

        @Override
        public byte[] derive(String purpose, byte[] context) {
            throw new UnsupportedOperationException();
        }
    }

    static Ed25519SigningService service(String seedHex) {
        return new Ed25519SigningService(new FixedKeys(HEX.parseHex(seedHex)));
    }

    @Test
    void rfc8032TestVector1() {
        Ed25519SigningService s = service("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        assertEquals("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                HEX.formatHex(Ed25519SigningService.raw(Ed25519SigningService.publicKeyFromRaw(
                        HEX.parseHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")))));
        byte[] signature = s.sign(new byte[0]);
        assertEquals("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
                HEX.formatHex(signature));
        assertEquals(Ed25519SigningService.kidOf(Ed25519SigningService.publicKeyFromRaw(
                HEX.parseHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"))), s.currentKid(),
                "the public key derived from the seed is the RFC one");
    }

    @Test
    void rfc8032TestVector2() {
        Ed25519SigningService s = service("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        byte[] signature = s.sign(new byte[] {0x72});
        assertEquals("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
                HEX.formatHex(signature));
        assertTrue(s.verify(new byte[] {0x72}, signature, s.currentKid()));
    }

    @Test
    void tamperedDataSignatureOrKidIsRefused() {
        Ed25519SigningService s = service("0101010101010101010101010101010101010101010101010101010101010101");
        byte[] data = "{\"a\":\"b\"}".getBytes(StandardCharsets.UTF_8);
        byte[] signature = s.sign(data);
        assertTrue(s.verify(data, signature, s.currentKid()));

        byte[] otherData = data.clone();
        otherData[2] ^= 1;
        assertFalse(s.verify(otherData, signature, s.currentKid()), "one byte changed in the data");
        byte[] otherSignature = signature.clone();
        otherSignature[10] ^= 1;
        assertFalse(s.verify(data, otherSignature, s.currentKid()), "one byte changed in the signature");
        assertFalse(s.verify(data, signature, "ed25519-unknownkid00"), "unknown kid");
        assertFalse(s.verify(data, new byte[63], s.currentKid()), "wrong length");
        assertFalse(s.verify(null, signature, s.currentKid()));
    }

    @Test
    void retiredKeysStillVerifyOldSignatures() {
        Ed25519SigningService old = service("0202020202020202020202020202020202020202020202020202020202020202");
        byte[] data = "certificate signed in 2026".getBytes(StandardCharsets.UTF_8);
        byte[] signature = old.sign(data);

        Ed25519SigningService rotated = service("0303030303030303030303030303030303030303030303030303030303030303");
        assertFalse(rotated.verify(data, signature, old.currentKid()), "unknown before trust()");
        String kid = rotated.trust(Ed25519SigningService.publicKeyFromRaw(raw(old)));
        assertEquals(old.currentKid(), kid);
        assertTrue(rotated.verify(data, signature, kid));
        assertFalse(rotated.currentKid().equals(old.currentKid()));
    }

    @Test
    void theSeedHandedOutByTheKeyServiceIsWiped() {
        FixedKeys keys = new FixedKeys(HEX.parseHex("0404040404040404040404040404040404040404040404040404040404040404"));
        new Ed25519SigningService(keys);
        assertArrayEquals(new byte[32], keys.lastHandedOut);
    }

    @Test
    void aSeedOfTheWrongSizeIsRefused() {
        assertThrows(IllegalStateException.class, () -> new Ed25519SigningService(new FixedKeys(new byte[16])));
    }

    private static byte[] raw(Ed25519SigningService s) {
        String pem = s.publicKeyPem().replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
        byte[] der = java.util.Base64.getDecoder().decode(pem);
        return java.util.Arrays.copyOfRange(der, der.length - 32, der.length);
    }
}
