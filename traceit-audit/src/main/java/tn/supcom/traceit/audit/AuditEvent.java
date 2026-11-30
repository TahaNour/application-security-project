package tn.supcom.traceit.audit;

import java.util.Objects;
import java.util.UUID;

/**
 * One security-relevant event (login, refusal, import, download, verification...).
 *
 * Frozen contract (owner: A). Never put a secret, a password, a token or the
 * content of a hidden message in any field.
 *
 * @param actor         who did it (user id or "anonymous")
 * @param action        what happened (for example LOGIN_FAILED, VISUAL_IMPORTED)
 * @param target        what it applied to (an object id), may be null
 * @param result        outcome (SUCCESS, FAILURE, DENIED)
 * @param ip            client address, may be null
 * @param correlationId id that links the event to the HTTP request and to the technical log
 */
public record AuditEvent(String actor, String action, String target,
                         String result, String ip, UUID correlationId) {

    public AuditEvent {
        Objects.requireNonNull(actor, "actor");
        Objects.requireNonNull(action, "action");
        Objects.requireNonNull(result, "result");
        Objects.requireNonNull(correlationId, "correlationId");
    }
}
