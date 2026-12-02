package tn.supcom.traceit.api.error;

import java.util.UUID;

public record ProblemDetail(
        String type,
        String title,
        int status,
        String instance,
        UUID correlationId
) {
}