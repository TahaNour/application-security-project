package tn.supcom.traceit.crypto;

/**
 * Only door to the secrets (frozen contract, owner: A; used by B and C).
 *
 * Final behaviour: secrets are read from the Elytron credential store, never
 * from code, database or repository (SEC-CRYP-02). Callers must overwrite the
 * returned arrays with zeros as soon as they are done (SEC-CRYP-07).
 */
public interface KeyService {

    /** Returns the secret stored under the given alias (for example "kek"). */
    byte[] secret(String alias);

    /**
     * Derives a purpose-specific key with HKDF-SHA256 (K_wm per organisation,
     * K_fp per campaign, K_st per copy). Derived keys are never stored.
     *
     * @param purpose short label of the use (for example "watermark")
     * @param context extra data that makes the key specific (for example an organisation id)
     */
    byte[] derive(String purpose, byte[] context);
}
