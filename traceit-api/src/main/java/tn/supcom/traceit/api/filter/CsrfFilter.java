package tn.supcom.traceit.api.filter;

import jakarta.annotation.Priority;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

import jakarta.ws.rs.ForbiddenException;
import jakarta.ws.rs.Priorities;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.PreMatching;

import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.ext.Provider;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.Set;

@Provider
@PreMatching
@Priority(Priorities.AUTHENTICATION - 25)
public class CsrfFilter implements ContainerRequestFilter {

    public static final String SESSION_ATTRIBUTE =
            "traceit.csrfToken";

    private static final String CSRF_HEADER =
            "X-CSRF-Token";

    private static final Set<String> PROTECTED_METHODS =
            Set.of("POST", "PUT", "DELETE", "PATCH");

    private static final Set<String> ALLOWED_ORIGINS =
            Set.of(
                    "https://www.traceit.local",
                    "https://traceit.local",
                    "https://api.traceit.local:8443"
            );

    @Context
    private HttpServletRequest request;

    @Override
    public void filter(
            ContainerRequestContext context) {

        String method = context.getMethod();

        if (!PROTECTED_METHODS.contains(method)) {
            return;
        }

        List<String> origins =
                context.getHeaders().get("Origin");

        if (origins == null
                || origins.size() != 1
                || !ALLOWED_ORIGINS.contains(origins.getFirst())) {

            throw new ForbiddenException();
        }

        List<String> tokens =
                context.getHeaders().get(CSRF_HEADER);

        if (tokens == null || tokens.size() != 1) {
            throw new ForbiddenException();
        }

        String receivedToken = tokens.getFirst();

        HttpSession session = request.getSession(false);

        if (session == null) {
            throw new ForbiddenException();
        }

        Object storedToken =
                session.getAttribute(SESSION_ATTRIBUTE);

        if (!(storedToken instanceof String expectedToken)) {
            throw new ForbiddenException();
        }

        if (!tokensMatch(expectedToken, receivedToken)) {
            throw new ForbiddenException();
        }
    }

    static boolean tokensMatch(
            String expectedToken,
            String receivedToken) {

        if (expectedToken == null || receivedToken == null) {
            return false;
        }

        if (expectedToken.isBlank()
                || receivedToken.isBlank()
                || expectedToken.length() > 128
                || receivedToken.length() > 128) {

            return false;
        }

        return MessageDigest.isEqual(
                expectedToken.getBytes(
                        StandardCharsets.UTF_8
                ),
                receivedToken.getBytes(
                        StandardCharsets.UTF_8
                )
        );
    }
}
