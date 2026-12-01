package tn.supcom.traceit.api.auth;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;

public interface AuthAccountStore {

    Optional<Argon2IdentityStore.Account> findByEmail(
            String normalizedEmail
    );

    Optional<Profile> findById(UUID userId);

    /*
     * Atomically accept a counter greater than the last
     * accepted counter for the current TOTP secret.
     *
     * Return true only after a successful commit.
     */
    boolean acceptTotpCounter(
            UUID userId,
            byte[] expectedEncryptedSecret,
            long counter
    );

    record Profile(
            UUID userId,
            boolean enabled,
            boolean mfaRequired,
            Set<String> roles,
            byte[] encryptedTotpSecret
    ) {

        public Profile {
            roles = Set.copyOf(roles);

            if (encryptedTotpSecret != null) {
                encryptedTotpSecret =
                        encryptedTotpSecret.clone();
            }
        }

        @Override
        public byte[] encryptedTotpSecret() {

            return encryptedTotpSecret == null
                    ? null
                    : encryptedTotpSecret.clone();
        }

        @Override
        public String toString() {

            return "Profile[REDACTED]";
        }
    }
}
