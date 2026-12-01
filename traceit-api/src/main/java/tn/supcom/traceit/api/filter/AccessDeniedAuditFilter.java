package tn.supcom.traceit.api.filter;

import jakarta.annotation.Priority;
import jakarta.inject.Inject;

import jakarta.servlet.http.HttpServletRequest;

import jakarta.ws.rs.Priorities;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ContainerResponseFilter;

import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.ext.Provider;

import tn.supcom.traceit.api.auth.AuthAudit;

import java.security.Principal;
import java.util.UUID;

@Provider
@Priority(Priorities.USER)
public class AccessDeniedAuditFilter
        implements ContainerResponseFilter {

    @Inject
    AuthAudit authAudit;

    @Context
    HttpServletRequest request;

    @Override
    public void filter(
            ContainerRequestContext requestContext,
            ContainerResponseContext responseContext) {

        int status = responseContext.getStatus();

        // Audit only unauthorized and forbidden responses.

        if (status != 401 && status != 403) {

            return;
        }

        // Prevent duplicate audit events.

        if (Boolean.TRUE.equals(
                request.getAttribute(
                        AuthAudit.DENIAL_AUDITED
                ))) {

            return;
        }

        // Retrieve authenticated user if available.

        UUID actor = null;

        Principal principal =
                request.getUserPrincipal();

        if (principal != null) {

            try {

                actor = UUID.fromString(
                        principal.getName()
                );

            } catch (IllegalArgumentException ignored) {

                // Unknown principal format.
            }
        }

        // Reuse the correlation identifier.

        UUID correlationId =
                AuthAudit.correlationId(request);

        // Record access denial.

        authAudit.failure(
                AuthAudit.Action.ACCESS_DENIED,
                actor,
                request.getRemoteAddr(),
                correlationId
        );

        // Mark this request as already audited.

        request.setAttribute(
                AuthAudit.DENIAL_AUDITED,
                true
        );

        responseContext.getHeaders().putSingle(
                "X-Correlation-Id",
                correlationId.toString()
        );
    }
}
