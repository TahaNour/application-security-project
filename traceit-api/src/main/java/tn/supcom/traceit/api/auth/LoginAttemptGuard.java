package tn.supcom.traceit.api.auth;

import jakarta.security.enterprise.identitystore
        .CredentialValidationResult;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;

public final class LoginAttemptGuard {

    private static final int MAX_PAIR_FAILURES = 5;

    private static final int MAX_IP_FAILURES = 20;

    private static final int MAX_TRACKED_ENTRIES = 10_000;

    private static final Duration BLOCK_DURATION =
            Duration.ofMinutes(15);

    private static final Duration IP_WINDOW =
            Duration.ofMinutes(10);

    private final Clock clock;

    private final Map<AccountIp, PairState> pairs =
            new HashMap<>();

    private final Map<String, IpState> addresses =
            new HashMap<>();

    public LoginAttemptGuard() {

        this(Clock.systemUTC());
    }

    LoginAttemptGuard(Clock clock) {

        this.clock = Objects.requireNonNull(clock);
    }

    public enum Outcome {

        VERIFIED,
        INVALID,
        LOCKED,
        IP_LIMIT,
        BUSY
    }

    public record Result(
        Outcome outcome,
        CredentialValidationResult credential,
        long retryAfterSeconds,
        boolean lockCreated
) {

    public Result(
            Outcome outcome,
            CredentialValidationResult credential,
            long retryAfterSeconds) {

        this(
                outcome,
                credential,
                retryAfterSeconds,
                false
        );
    }
}
    private record AccountIp(
            String account,
            String ip
    ) {
    }

    private static final class PairState {

        int failures;
        int pending;

        Instant lockedUntil;
        Instant lastActivity;

        PairState(Instant now) {

            lastActivity = now;
        }

        void refresh(Instant now) {

            if (pending == 0
                    && !now.isBefore(
                            lastActivity.plus(BLOCK_DURATION)
                    )) {

                failures = 0;
                lockedUntil = null;
            }
        }

        boolean isLocked(Instant now) {

            return lockedUntil != null
                    && now.isBefore(lockedUntil);
        }
    }

    private static final class IpState {

        final Deque<Instant> failures =
                new ArrayDeque<>();

        int pending;

        void prune(Instant now) {

            Instant cutoff = now.minus(IP_WINDOW);

            while (!failures.isEmpty()
                    && !failures.peekFirst()
                            .isAfter(cutoff)) {

                failures.removeFirst();
            }
        }
    }

    public Result verify(
            String account,
            String ip,
            Supplier<CredentialValidationResult> validation) {

        Objects.requireNonNull(validation);

        String normalized = normalizeAccount(account);

        if (normalized.isBlank()
                || normalized.length() > 254
                || ip == null
                || ip.isBlank()
                || ip.length() > 128) {

            return denied(Outcome.INVALID);
        }

        AccountIp key = new AccountIp(
                normalized,
                ip
        );

        PairState pair;
        IpState address;

        synchronized (this) {

            Instant now = clock.instant();

            cleanupIfNecessary(now);

            address = addresses.get(ip);

            if (address == null) {

                if (addresses.size() >= MAX_TRACKED_ENTRIES) {

                    return denied(Outcome.BUSY);
                }

                address = new IpState();

                addresses.put(ip, address);
            }

            address.prune(now);

            if (address.failures.size() >= MAX_IP_FAILURES) {

                return ipLimited(address, now);
            }

            pair = pairs.get(key);

            if (pair == null) {

                if (pairs.size() >= MAX_TRACKED_ENTRIES) {

                    return denied(Outcome.BUSY);
                }

                pair = new PairState(now);

                pairs.put(key, pair);
            }

            pair.refresh(now);

            if (pair.isLocked(now)) {

                return denied(Outcome.LOCKED);
            }

            // Reserve a place before password verification.

            if (pair.failures + pair.pending
                    >= MAX_PAIR_FAILURES
                    || address.failures.size() + address.pending
                    >= MAX_IP_FAILURES) {

                return denied(Outcome.BUSY);
            }

            pair.pending++;
            address.pending++;

            pair.lastActivity = now;
        }

        CredentialValidationResult result;

        try {

            result = Objects.requireNonNull(
                    validation.get()
            );

        } catch (
                Argon2PasswordHasher
                        .HashCapacityExceededException e) {

            cancel(pair, address);

            return denied(Outcome.BUSY);

        } catch (RuntimeException | Error e) {

            cancel(pair, address);

            throw e;
        }

        synchronized (this) {

            Instant now = clock.instant();

            pair.pending--;
            address.pending--;

            pair.lastActivity = now;

            address.prune(now);

            if (result.getStatus()
                    == CredentialValidationResult.Status.VALID) {

                pair.failures = 0;
                pair.lockedUntil = null;

                return new Result(
                        Outcome.VERIFIED,
                        result,
                        0
                );
            }

            pair.failures++;

            address.failures.addLast(now);

            boolean lockCreated =
        pair.failures >= MAX_PAIR_FAILURES;

        if (lockCreated) {

            pair.lockedUntil =
                    now.plus(BLOCK_DURATION);
        }

        if (address.failures.size() >= MAX_IP_FAILURES) {

            Result limited = ipLimited(address, now);

            return new Result(
                    Outcome.IP_LIMIT,
                    null,
                    limited.retryAfterSeconds(),
                    lockCreated
            );
        }

        return new Result(
                Outcome.INVALID,
                null,
                0,
                lockCreated
        );
        }
    }

    private synchronized void cancel(
            PairState pair,
            IpState address) {

        pair.pending--;
        address.pending--;

        pair.lastActivity = clock.instant();
    }

    private void cleanupIfNecessary(Instant now) {

        if (pairs.size() >= MAX_TRACKED_ENTRIES) {

            pairs.entrySet().removeIf(entry -> {

                PairState state = entry.getValue();

                return state.pending == 0
                        && !now.isBefore(
                                state.lastActivity
                                        .plus(BLOCK_DURATION)
                        );
            });
        }

        if (addresses.size() >= MAX_TRACKED_ENTRIES) {

            addresses.entrySet().removeIf(entry -> {

                IpState state = entry.getValue();

                state.prune(now);

                return state.pending == 0
                        && state.failures.isEmpty();
            });
        }
    }

    private static Result ipLimited(
            IpState state,
            Instant now) {

        Instant availableAt = state.failures
                .peekFirst()
                .plus(IP_WINDOW);

        long milliseconds =
                Duration.between(now, availableAt)
                        .toMillis();

        long seconds = Math.max(
                1L,
                (milliseconds + 999L) / 1000L
        );

        return new Result(
                Outcome.IP_LIMIT,
                null,
                seconds
        );
    }

    private static Result denied(Outcome outcome) {

        return new Result(outcome, null, 0);
    }

    private static String normalizeAccount(
            String account) {

        if (account == null) {

            return "";
        }

        return account.strip()
                .toLowerCase(Locale.ROOT);
    }
}
