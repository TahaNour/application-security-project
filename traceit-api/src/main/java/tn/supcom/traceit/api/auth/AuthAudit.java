package tn.supcom.traceit.api.auth;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.transaction.Transactional;

import tn.supcom.traceit.audit.AuditEvent;
import tn.supcom.traceit.audit.AuditService;
import tn.supcom.traceit.audit.LogSanitizer;

import java.util.Objects;
import java.util.UUID;

@ApplicationScoped
public class AuthAudit {

    public static final String CORRELATION_ATTRIBUTE =
            "traceit.correlationId";

    public static final String DENIAL_AUDITED =
            "traceit.accessDenialAudited";

    @Inject
    AuditService auditService;

    public enum Action {

        LOGIN_SUCCESS,
        LOGIN_FAILED,
        ACCOUNT_LOCKED,
        TOTP_FAILED,
        ROLE_ELEVATION,
        ACCESS_DENIED
    }

    @Transactional
    public void success(
            Action action,
            UUID actor,
            String ip,
            UUID correlationId) {

        auditService.record(
                event(
                        action,
                        actor,
                        ip,
                        correlationId,
                        "SUCCESS"
                )
        );
    }

    @Transactional(
            Transactional.TxType.REQUIRES_NEW
    )
    public void failure(
            Action action,
            UUID actor,
            String ip,
            UUID correlationId) {

        auditService.record(
                event(
                        action,
                        actor,
                        ip,
                        correlationId,
                        "DENIED"
                )
        );
    }

    static AuditEvent event(
            Action action,
            UUID actor,
            String ip,
            UUID correlationId,
            String result) {

        Objects.requireNonNull(action);
        Objects.requireNonNull(correlationId);

        return new AuditEvent(
                actor == null
                        ? "anonymous"
                        : actor.toString(),

                action.name(),

                "authentication",

                result,

                LogSanitizer.clean(ip),

                correlationId
        );
    }

    public static UUID correlationId(
            HttpServletRequest request) {

        Object existing = request.getAttribute(
                CORRELATION_ATTRIBUTE
        );

        if (existing instanceof UUID uuid) {

            return uuid;
        }

        if (existing instanceof String value) {

            try {

                UUID uuid = UUID.fromString(value);

                request.setAttribute(
                        CORRELATION_ATTRIBUTE,
                        uuid
                );

                return uuid;

            } catch (IllegalArgumentException ignored) {

                // Generate a valid server-side identifier.
            }
        }

        UUID correlationId = UUID.randomUUID();

        request.setAttribute(
                CORRELATION_ATTRIBUTE,
                correlationId
        );

        return correlationId;
    }
}
