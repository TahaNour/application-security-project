package tn.supcom.traceit.api.auth;

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;

import jakarta.json.Json;
import jakarta.json.JsonObject;

import jakarta.security.enterprise.AuthenticationException;
import jakarta.security.enterprise.AuthenticationStatus;

import jakarta.security.enterprise.authentication.mechanism.http
        .HttpAuthenticationMechanism;

import jakarta.security.enterprise.authentication.mechanism.http
        .HttpMessageContext;

import jakarta.security.enterprise.credential.Credential;
import jakarta.security.enterprise.credential.UsernamePasswordCredential;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import jakarta.servlet.ServletException;

import tn.supcom.traceit.crypto.CryptoService;
import tn.supcom.traceit.api.filter.CsrfFilter;

import java.io.IOException;
import java.io.Serializable;

import java.security.SecureRandom;
import java.time.Instant;

import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;
import java.util.logging.Logger;

@ApplicationScoped
public class TraceItAuthMechanism
        implements HttpAuthenticationMechanism {

    public static final String PENDING_ATTRIBUTE =
            "traceit.pendingAuthentication";

    public static final String AUTHENTICATED_ATTRIBUTE =
            "traceit.authenticated";

    private static final Logger LOGGER =
            Logger.getLogger(
                    TraceItAuthMechanism.class.getName()
            );

    private static final SecureRandom RANDOM =
            new SecureRandom();

    @Inject
    Instance<AuthAccountStore> accounts;

    @Inject
    Instance<CryptoService> crypto;

    // ==========================================
    // STEP 116.1 - Inject AuditService wrapper
    // ==========================================

    @Inject
    AuthAudit authAudit;

    private Argon2IdentityStore identityStore;

    private final LoginAttemptGuard attemptGuard =
            new LoginAttemptGuard();

    private final TotpService totpService =
            new TotpService();

    private record SessionIdentity(
            UUID userId,
            boolean mfaVerified
    ) implements Serializable {
    }

    @PostConstruct
    void initialize() {

        identityStore = new Argon2IdentityStore(
                new Argon2PasswordHasher(),
                email -> accounts.get().findByEmail(email)
        );
    }

    @Override
    public AuthenticationStatus validateRequest(
            HttpServletRequest request,
            HttpServletResponse response,
            HttpMessageContext context)
            throws AuthenticationException {

        HttpSession session =
                request.getSession(false);

        // Check existing authentication state.

        if (session != null) {

            synchronized (session) {

                Object pending =
                        session.getAttribute(
                                PENDING_ATTRIBUTE
                        );

                if (pending instanceof
                        PendingAuthentication state) {

                    if (!state.canAttempt(Instant.now())) {

                        session.invalidate();

                        return denied(
                                request, response, 401
                        );
                    }

                    // Only the TOTP endpoint is allowed
                    // during partial authentication.

                    if (!isTotpRequest(request)) {

                        return denied(
                                request, response, 401
                        );
                    }

                    if (!context.isAuthenticationRequest()) {

                        return context.doNothing();
                    }

                    Credential credential =
                            context.getAuthParameters()
                                    .getCredential();

                    if (!(credential instanceof
                            TotpCredential totp)) {

                        return denied(
                                request, response, 401
                        );
                    }

                    return verifyTotp(
                            request,
                            response,
                            context,
                            session,
                            state,
                            totp
                    );
                }

                Object authenticated =
                        session.getAttribute(
                                AUTHENTICATED_ATTRIBUTE
                        );

                if (authenticated instanceof
                        SessionIdentity identity) {

                    if (context.isAuthenticationRequest()) {

                        return denied(
                                request, response, 401
                        );
                    }

                    if (!accounts.isResolvable()) {

                        return denied(
                                request, response, 503
                        );
                    }

                    var profile = accounts.get()
                            .findById(identity.userId());

                    if (profile.isEmpty()
                            || !profile.get().enabled()
                            || (profile.get().mfaRequired()
                            && !identity.mfaVerified())) {

                        session.invalidate();

                        return denied(
                                request, response, 401
                        );
                    }

                    return context.notifyContainerAboutLogin(
                            identity.userId().toString(),
                            profile.get().roles()
                    );
                }
            }
        }

        // Anonymous requests.

        if (!context.isAuthenticationRequest()) {

            if (context.isProtected()) {

                return denied(
                        request, response, 401
                );
            }

            return context.doNothing();
        }

        // Authentication must start through /auth/login.

        if (!isLoginRequest(request)) {

            return denied(
                    request, response, 401
            );
        }

        Credential credential =
                context.getAuthParameters()
                        .getCredential();

        if (!(credential instanceof
                UsernamePasswordCredential login)) {

            return denied(
                    request, response, 401
            );
        }

        if (!accounts.isResolvable()) {

            return denied(
                    request, response, 503
            );
        }

        // A pre-login CSRF session must exist.

        if (session == null) {

            return denied(
                    request, response, 403
            );
        }

        synchronized (session) {

            // Recheck state after acquiring the lock.

            if (session.getAttribute(PENDING_ATTRIBUTE) != null
                    || session.getAttribute(
                            AUTHENTICATED_ATTRIBUTE
                    ) != null) {

                return denied(
                        request, response, 401
                );
            }

            return verifyPassword(
                    request,
                    response,
                    context,
                    session,
                    login
            );
        }
    }

    // ==========================================
    // PASSWORD VERIFICATION
    // ==========================================

    private AuthenticationStatus verifyPassword(
            HttpServletRequest request,
            HttpServletResponse response,
            HttpMessageContext context,
            HttpSession session,
            UsernamePasswordCredential login)
            throws AuthenticationException {

        LoginAttemptGuard.Result attempt =
                attemptGuard.verify(
                        login.getCaller(),
                        request.getRemoteAddr(),
                        () -> identityStore.validate(login)
                );

        // ==========================================
        // STEP 116.3 - Audit account lockout
        // ==========================================

        if (attempt.lockCreated()) {

            authAudit.failure(
                    AuthAudit.Action.ACCOUNT_LOCKED,
                    null,
                    request.getRemoteAddr(),
                    AuthAudit.correlationId(request)
            );
        }

        switch (attempt.outcome()) {

            case INVALID, LOCKED -> {

                return denied(
                        request, response, 401
                );
            }

            case IP_LIMIT -> {

                response.setHeader(
                        "Retry-After",
                        Long.toString(
                                attempt.retryAfterSeconds()
                        )
                );

                return denied(
                        request, response, 429
                );
            }

            case BUSY -> {

                response.setHeader(
                        "Retry-After", "1"
                );

                return denied(
                        request, response, 503
                );
            }

            case VERIFIED -> {

                // Continue authentication.
            }
        }

        UUID userId = UUID.fromString(
                attempt.credential()
                        .getCallerPrincipal().getName()
        );

        var account =
                accounts.get().findById(userId);

        if (account.isEmpty()
                || !account.get().enabled()) {

            return denied(
                    request, response, 401
            );
        }

        var profile = account.get();

        // Accounts without mandatory MFA.

        if (!profile.mfaRequired()) {

            return finishAuthentication(
                    request,
                    response,
                    context,
                    session,
                    profile,
                    false
            );
        }

        // MFA accounts require an available
        // cryptographic service and an enrolled secret.

        if (!crypto.isResolvable()
                || profile.encryptedTotpSecret() == null) {

            return denied(
                    request, response, 503
            );
        }

        // Protect against session fixation.

        request.changeSessionId();

        session.setAttribute(
                PENDING_ATTRIBUTE,
                PendingAuthentication.start(
                        userId,
                        Instant.now()
                )
        );

        // Rotate CSRF token.

        String csrfToken =
                csrfToken(session, true);

        writeJson(
                response,
                202,
                "application/json",
                Json.createObjectBuilder()
                        .add(
                                "state",
                                "PASSWORD_VERIFIED"
                        )
                        .add("mfaRequired", true)
                        .add("csrfToken", csrfToken)
                        .build()
        );

        // Do not register an authenticated principal
        // before successful MFA verification.

        return AuthenticationStatus.SEND_CONTINUE;
    }

    // ==========================================
    // TOTP VERIFICATION
    // ==========================================

    private AuthenticationStatus verifyTotp(
            HttpServletRequest request,
            HttpServletResponse response,
            HttpMessageContext context,
            HttpSession session,
            PendingAuthentication pending,
            TotpCredential credential)
            throws AuthenticationException {

        if (!accounts.isResolvable()
                || !crypto.isResolvable()) {

            return denied(
                    request, response, 503
            );
        }

        var account = accounts.get()
                .findById(pending.userId());

        if (account.isEmpty()
                || !account.get().enabled()) {

            session.invalidate();

            return denied(
                    request, response, 401
            );
        }

        var profile = account.get();

        byte[] encrypted =
                profile.encryptedTotpSecret();

        if (encrypted == null) {

            return denied(
                    request, response, 503
            );
        }

        byte[] secret = null;

        boolean accepted;

        try {

            // Decrypt the TOTP secret.

            secret = crypto.get().decrypt(
                    encrypted,
                    "totp:" + pending.userId()
            );

            // Verify TOTP and prevent replay.

            accepted = totpService.verify(
                    secret,
                    credential.code(),
                    Instant.now(),
                    counter -> accounts.get()
                            .acceptTotpCounter(
                                    pending.userId(),
                                    encrypted,
                                    counter
                            )
            );

        } finally {

            // Remove the decrypted secret from memory.

            if (secret != null) {

                Arrays.fill(secret, (byte) 0);
            }
        }

        if (!accepted) {

            PendingAuthentication updated =
                    pending.recordFailure();

            if (updated.isLocked()
                    || updated.isExpired(Instant.now())) {

                session.invalidate();

            } else {

                session.setAttribute(
                        PENDING_ATTRIBUTE,
                        updated
                );
            }

            // ==========================================
            // STEP 116.4 - Audit failed TOTP verification
            // ==========================================

            authAudit.failure(
                    AuthAudit.Action.TOTP_FAILED,
                    pending.userId(),
                    request.getRemoteAddr(),
                    AuthAudit.correlationId(request)
            );

            return denied(
                    request, response, 401
            );
        }

        // Recheck expiration before full authentication.

        if (pending.isExpired(Instant.now())) {

            session.invalidate();

            return denied(
                    request, response, 401
            );
        }

        return finishAuthentication(
                request,
                response,
                context,
                session,
                profile,
                true
        );
    }

    // ==========================================
    // COMPLETE AUTHENTICATION
    // ==========================================

    private AuthenticationStatus finishAuthentication(
            HttpServletRequest request,
            HttpServletResponse response,
            HttpMessageContext context,
            HttpSession session,
            AuthAccountStore.Profile profile,
            boolean mfaVerified)
            throws AuthenticationException {

        // Rotate session identifier.

        request.changeSessionId();

        // Remove intermediate authentication state.

        session.removeAttribute(
                PENDING_ATTRIBUTE
        );

        // Rotate CSRF token.

        csrfToken(session, true);

        AuthenticationStatus status =
                context.notifyContainerAboutLogin(
                        profile.userId().toString(),
                        profile.roles()
                );

        // ==========================================
        // STEP 116.5 - Audit successful authentication
        // ==========================================

        if (status == AuthenticationStatus.SUCCESS) {

            try {

                UUID correlationId =
                        AuthAudit.correlationId(request);

                authAudit.success(
                        AuthAudit.Action.LOGIN_SUCCESS,
                        profile.userId(),
                        request.getRemoteAddr(),
                        correlationId
                );

                response.setHeader(
                        "X-Correlation-Id",
                        correlationId.toString()
                );

                session.setAttribute(
                        AUTHENTICATED_ATTRIBUTE,
                        new SessionIdentity(
                                profile.userId(),
                                mfaVerified
                        )
                );

            } catch (RuntimeException e) {

                // Fail closed if mandatory audit fails.

                session.invalidate();

                try {

                    request.logout();

                } catch (ServletException logoutError) {

                    e.addSuppressed(logoutError);
                }

                throw new AuthenticationException(
                        "Authentication audit failed",
                        e
                );
            }

        } else {

            session.invalidate();
        }

        return status;
    }

    // ==========================================
    // CSRF TOKEN MANAGEMENT
    // ==========================================

    static String csrfToken(
            HttpSession session,
            boolean rotate) {

        synchronized (session) {

            Object existing =
                    session.getAttribute(
                            CsrfFilter.SESSION_ATTRIBUTE
                    );

            if (!rotate
                    && existing instanceof String token) {

                return token;
            }

            byte[] bytes = new byte[32];

            RANDOM.nextBytes(bytes);

            try {

                String token = Base64.getUrlEncoder()
                        .withoutPadding()
                        .encodeToString(bytes);

                session.setAttribute(
                        CsrfFilter.SESSION_ATTRIBUTE,
                        token
                );

                return token;

            } finally {

                Arrays.fill(bytes, (byte) 0);
            }
        }
    }

    // ==========================================
    // STEP 116.2 - Centralized security denial audit
    // ==========================================

    private AuthenticationStatus denied(
            HttpServletRequest request,
            HttpServletResponse response,
            int status)
            throws AuthenticationException {

        UUID correlationId =
                AuthAudit.correlationId(request);

        String ip = request.getRemoteAddr();

        // Audit denied login requests.

        if (isLoginRequest(request)) {

            authAudit.failure(
                    AuthAudit.Action.LOGIN_FAILED,
                    null,
                    ip,
                    correlationId
            );
        }

        // Audit unauthorized and forbidden requests.

        if (status == 401 || status == 403) {

            // Avoid duplicate audit events.

            if (!Boolean.TRUE.equals(
                    request.getAttribute(
                            AuthAudit.DENIAL_AUDITED
                    ))) {

                authAudit.failure(
                        AuthAudit.Action.ACCESS_DENIED,
                        null,
                        ip,
                        correlationId
                );

                request.setAttribute(
                        AuthAudit.DENIAL_AUDITED,
                        true
                );
            }
        }

        return problem(
                request,
                response,
                status
        );
    }

    // ==========================================
    // RFC 9457 ERROR RESPONSE
    // ==========================================

    static AuthenticationStatus problem(
            HttpServletRequest request,
            HttpServletResponse response,
            int status)
            throws AuthenticationException {

        // ==========================================
        // STEP 116.6 - Shared Correlation ID
        // ==========================================

        UUID correlationId =
                AuthAudit.correlationId(request);

        String title = switch (status) {

            case 401 -> "Unauthorized";

            case 403 -> "Forbidden";

            case 429 -> "Too Many Requests";

            case 503 -> "Service Unavailable";

            default -> "Internal Server Error";
        };

        response.setHeader(
                "X-Correlation-Id",
                correlationId.toString()
        );

        LOGGER.warning(
                "correlationId=" + correlationId
                        + " authenticationStatus=" + status
        );

        writeJson(
                response,
                status,
                "application/problem+json",
                Json.createObjectBuilder()
                        .add("type", "about:blank")
                        .add("title", title)
                        .add("status", status)
                        .add(
                                "instance",
                                "urn:uuid:" + correlationId
                        )
                        .add(
                                "correlationId",
                                correlationId.toString()
                        )
                        .build()
        );

        return AuthenticationStatus.SEND_FAILURE;
    }

    // ==========================================
    // JSON RESPONSE
    // ==========================================

    static void writeJson(
            HttpServletResponse response,
            int status,
            String contentType,
            JsonObject body)
            throws AuthenticationException {

        response.setStatus(status);

        response.setContentType(contentType);

        response.setCharacterEncoding("UTF-8");

        response.setHeader(
                "Cache-Control", "no-store"
        );

        response.setHeader(
                "X-Content-Type-Options", "nosniff"
        );

        try {

            response.getWriter().write(
                    body.toString()
            );

            response.flushBuffer();

        } catch (IOException e) {

            throw new AuthenticationException(
                    "Authentication response failed",
                    e
            );
        }
    }

    // ==========================================
    // ENDPOINT IDENTIFICATION
    // ==========================================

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