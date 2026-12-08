package tn.supcom.traceit.audit;

/** Keeps traceit-audit independent of traceit-crypto: A writes a 10-line adapter over C's SigningService. */
public interface CheckpointSigner {
    String kid();
    byte[] sign(byte[] canonicalJson);
    boolean verify(byte[] data, byte[] signature, String kid);
}
