package tn.supcom.traceit.api.auth;

import java.io.Serializable;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public record PendingAuthentication(
        UUID userId,
        Instant expiresAt,
        int failedAttempts
) implements Serializable {

    public static final int MAX_ATTEMPTS = 5;

    public static final Duration VALIDITY =
            Duration.ofMinutes(5);

    public static final String STATE =
            "PASSWORD_VERIFIED";

    public PendingAuthentication {

        Objects.requireNonNull(userId);
        Objects.requireNonNull(expiresAt);

        if (failedAttempts < 0
                || failedAttempts > MAX_ATTEMPTS) {

            throw new IllegalArgumentException(
                    "Invalid attempt count"
            );
        }
    }

    public static PendingAuthentication start(
            UUID userId,
            Instant now) {

        return new PendingAuthentication(
                userId,
                now.plus(VALIDITY),
                0
        );
    }

    public boolean isExpired(Instant now) {

        return !now.isBefore(expiresAt);
    }

    public boolean isLocked() {

        return failedAttempts >= MAX_ATTEMPTS;
    }

    public boolean canAttempt(Instant now) {

        return !isExpired(now)
                && !isLocked();
    }

    public PendingAuthentication recordFailure() {

        return new PendingAuthentication(
                userId,
                expiresAt,
                Math.min(
                        failedAttempts + 1,
                        MAX_ATTEMPTS
                )
        );
    }
}
