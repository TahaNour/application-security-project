package tn.supcom.traceit.api.auth;

import java.time.Clock;
import java.time.Instant;

import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

public final class PasswordResetService {

    private final TokenService tokens;

    private final PasswordPolicy policy;

    private final Argon2PasswordHasher hasher;

    private final ResetGateway gateway;

    private final Clock clock;

    public PasswordResetService(
            TokenService tokens,
            PasswordPolicy policy,
            Argon2PasswordHasher hasher,
            ResetGateway gateway,
            Clock clock) {

        this.tokens = Objects.requireNonNull(tokens);

        this.policy = Objects.requireNonNull(policy);

        this.hasher = Objects.requireNonNull(hasher);

        this.gateway = Objects.requireNonNull(gateway);

        this.clock = Objects.requireNonNull(clock);
    }

    public enum Outcome {

        SUCCESS,

        INVALID_TOKEN,

        INVALID_PASSWORD
    }

    public record ResetAccount(
            UUID userId,
            String email
    ) {
    }

    public interface ResetGateway {

        /*
         * Process requests identically for known
         * and unknown accounts.
         *
         * Only store the token hash.
         * Deliver the raw token only to a verified
         * account email address.
         */
        void submitRequest(
                String normalizedEmail,
                TokenService.IssuedToken issued
        );

        /*
         * Return an account only if the token is
         * unused and has not expired.
         */
        Optional<ResetAccount> findActive(
                String tokenHash,
                Instant now
        );

        /*
         * Atomically recheck expiry and token ownership,
         * consume the token, update the password hash,
         * invalidate other reset tokens and revoke
         * existing sessions.
         *
         * Also ensure the account lockout is cleared.
         *
         * Return true only after successful completion.
         */
        boolean consumeAndReset(
                String tokenHash,
                UUID userId,
                String passwordHash
        );
    }

    public void requestReset(String email) {

        if (email == null
                || email.isBlank()
                || email.length() > 254) {

            return;
        }

        String normalizedEmail = email.strip()
                .toLowerCase(Locale.ROOT);

        TokenService.IssuedToken issued =
                tokens.issue(clock.instant());

        gateway.submitRequest(
                normalizedEmail,
                issued
        );
    }

    public Outcome resetPassword(
            String token,
            String newPassword) {

        Optional<String> hash =
                tokens.hashToken(token);

        if (hash.isEmpty()) {

            return Outcome.INVALID_TOKEN;
        }

        Optional<ResetAccount> account =
                gateway.findActive(
                        hash.get(),
                        clock.instant()
                );

        if (account.isEmpty()) {

            return Outcome.INVALID_TOKEN;
        }

        ResetAccount user = account.get();

        if (!policy.isValid(
                newPassword,
                user.email())) {

            return Outcome.INVALID_PASSWORD;
        }

        String passwordHash =
                hasher.hash(newPassword);

        boolean updated =
                gateway.consumeAndReset(
                        hash.get(),
                        user.userId(),
                        passwordHash
                );

        return updated
                ? Outcome.SUCCESS
                : Outcome.INVALID_TOKEN;
    }
}
