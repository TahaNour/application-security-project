package tn.supcom.traceit.api.auth;

import jakarta.security.enterprise.credential.Credential;
import jakarta.security.enterprise.credential.UsernamePasswordCredential;

import jakarta.security.enterprise.identitystore.IdentityStore;
import jakarta.security.enterprise.identitystore.CredentialValidationResult;

import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;

public class Argon2IdentityStore
        implements IdentityStore {

    private final Argon2PasswordHasher hasher;

    private final Function<String, Optional<Account>>
            accountLookup;

    private final String dummyHash;

    public Argon2IdentityStore(
            Argon2PasswordHasher hasher,
            Function<String, Optional<Account>> accountLookup) {

        this.hasher = Objects.requireNonNull(hasher);

        this.accountLookup =
                Objects.requireNonNull(accountLookup);

        this.dummyHash = hasher.hash(
                UUID.randomUUID().toString()
        );
    }

    @Override
    public CredentialValidationResult validate(
            Credential credential) {

        if (!(credential instanceof
                UsernamePasswordCredential login)) {

            return CredentialValidationResult
                    .NOT_VALIDATED_RESULT;
        }

        String email = normalizeEmail(
                login.getCaller()
        );

        String password =
                login.getPasswordAsString();

        if (email == null || password == null) {

            return CredentialValidationResult
                    .INVALID_RESULT;
        }

        if (email.length() > 254
                || password.codePointCount(
                        0, password.length()
                ) > 128) {

            return CredentialValidationResult
                    .INVALID_RESULT;
        }

        Optional<Account> account =
                accountLookup.apply(email);

        String storedHash = account
                .map(Account::passwordHash)
                .orElse(dummyHash);

        boolean passwordMatches =
                hasher.verify(password, storedHash);

        if (account.isEmpty()
                || !passwordMatches
                || !account.get().enabled()) {

            return CredentialValidationResult
                    .INVALID_RESULT;
        }

        Account user = account.get();

        // Password verification only.
        // Do not register an authenticated caller
        // before completing the required MFA.

        return new CredentialValidationResult(
                user.id().toString(),
                Set.of()
        );
    }

    @Override
    public Set<ValidationType> validationTypes() {

        return Set.of(
                ValidationType.VALIDATE
        );
    }

    private static String normalizeEmail(
            String email) {

        if (email == null || email.isBlank()) {

            return null;
        }

        return email.strip()
                .toLowerCase(Locale.ROOT);
    }

    public record Account(
            UUID id,
            String email,
            String passwordHash,
            boolean enabled
    ) {

        @Override
        public String toString() {

            return "Account[REDACTED]";
        }
 
   }
}
