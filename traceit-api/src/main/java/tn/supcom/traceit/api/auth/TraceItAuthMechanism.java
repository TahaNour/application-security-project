package tn.supcom.traceit.api.auth;

import jakarta.security.enterprise.AuthenticationException;
import jakarta.security.enterprise.AuthenticationStatus;

import jakarta.security.enterprise.authentication.mechanism.http
        .HttpAuthenticationMechanism;

import jakarta.security.enterprise.authentication.mechanism.http
        .HttpMessageContext;

import jakarta.security.enterprise.credential.Credential;
import jakarta.security.enterprise.credential.UsernamePasswordCredential;

import jakarta.security.enterprise.identitystore
        .CredentialValidationResult;

import jakarta.security.enterprise.identitystore.IdentityStore;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import java.io.IOException;
import java.time.Clock;
import java.util.Objects;
import java.util.UUID;

public class TraceItAuthMechanism
        implements HttpAuthenticationMechanism {

    public static final String PENDING_ATTRIBUTE =
            "traceit.pendingAuthentication";

    private final IdentityStore identityStore;

    private final Clock clock;

    private final LoginAttemptGuard loginAttemptGuard;

    public TraceItAuthMechanism(
            IdentityStore identityStore) {

        this(identityStore, Clock.systemUTC());
    }

    TraceItAuthMechanism(
            IdentityStore identityStore,
            Clock clock) {

        this.identityStore =
                Objects.requireNonNull(identityStore);

        this.clock =
                Objects.requireNonNull(clock);

        this.loginAttemptGuard =
                new LoginAttemptGuard(clock);
    }

    @Override
    public AuthenticationStatus validateRequest(
            HttpServletRequest request,
            HttpServletResponse response,
            HttpMessageContext context)
            throws AuthenticationException {

        HttpSession session =
                request.getSession(false);

        PendingAuthentication pending =
                getPendingAuthentication(session);

        if (pending != null) {

            if (!pending.canAttempt(clock.instant())) {

                session.invalidate();

                return context.responseUnauthorized();
            }

            if (!isTotpRequest(request)) {

                return context.responseUnauthorized();
            }

            return context.doNothing();
        }

        if (!context.isAuthenticationRequest()) {

            if (context.isProtected()) {

                return context.responseUnauthorized();
            }

            return context.doNothing();
        }

        if (!isLoginRequest(request)
                || request.getUserPrincipal() != null) {

            return context.responseUnauthorized();
        }

        Credential credential =
                context.getAuthParameters()
                        .getCredential();

        if (!(credential instanceof
                UsernamePasswordCredential login)) {

            return context.responseUnauthorized();
        }

        String account = login.getCaller();

        String ip = request.getRemoteAddr();

        LoginAttemptGuard.Result attempt =
                loginAttemptGuard.verify(
                        account,
                        ip,
                        () -> identityStore.validate(credential)
                );

        switch (attempt.outcome()) {

            case INVALID, LOCKED -> {

                return context.responseUnauthorized();
            }

            case IP_LIMIT -> {

                response.setStatus(429);

                response.setHeader(
                        "Retry-After",
                        Long.toString(
                                attempt.retryAfterSeconds()
                        )
                );

                response.setHeader(
                        "Cache-Control", "no-store"
                );

                return AuthenticationStatus.SEND_FAILURE;
            }

            case BUSY -> {

                response.setStatus(503);

                response.setHeader(
                        "Retry-After", "1"
                );

                response.setHeader(
                        "Cache-Control", "no-store"
                );

                return AuthenticationStatus.SEND_FAILURE;
            }

            case VERIFIED -> {

                // Continue password verification flow.
            }
        }

        CredentialValidationResult result =
                attempt.credential();

        UUID userId = UUID.fromString(
                result.getCallerPrincipal().getName()
        );

        session = request.getSession(true);

        request.changeSessionId();

        PendingAuthentication newPending =
                PendingAuthentication.start(
                        userId,
                        clock.instant()
                );

        session.setAttribute(
                PENDING_ATTRIBUTE,
                newPending
        );

        response.setStatus(
                HttpServletResponse.SC_ACCEPTED
        );

        response.setContentType(
                "application/json"
        );

        response.setHeader(
                "Cache-Control", "no-store"
        );

        response.setHeader(
                "X-Content-Type-Options", "nosniff"
        );

        try {

            response.getWriter().write(
                    "{\"state\":\"PASSWORD_VERIFIED\","
                    + "\"mfaRequired\":true}"
            );

        } catch (IOException e) {

            session.invalidate();

            throw new AuthenticationException(
                    "Authentication response failed", e
            );
        }

        return AuthenticationStatus.SEND_CONTINUE;
    }

    private static PendingAuthentication
            getPendingAuthentication(
                    HttpSession session) {

        if (session == null) {

            return null;
        }

        Object value = session.getAttribute(
                PENDING_ATTRIBUTE
        );

        if (value instanceof
                PendingAuthentication pending) {

            return pending;
        }

        return null;
    }

    static boolean isLoginRequest(
            HttpServletRequest request) {

        return "POST".equals(request.getMethod())
                && request.getRequestURI().equals(
                        request.getContextPath()
                                + "/api/v1/auth/login"
                );
    }

    static boolean isTotpRequest(
            HttpServletRequest request) {

        return "POST".equals(request.getMethod())
                && request.getRequestURI().equals(
                        request.getContextPath()
                                + "/api/v1/auth/totp"
                );
    }
}