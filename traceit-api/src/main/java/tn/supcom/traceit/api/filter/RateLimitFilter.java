package tn.supcom.traceit.api.filter;

import io.github.bucket4j.Bucket;
import io.github.bucket4j.ConsumptionProbe;

import jakarta.annotation.Priority;

import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.WebApplicationException;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.PreMatching;

import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;

import java.time.Duration;

@Provider
@PreMatching
@Priority(Priorities.AUTHENTICATION - 100)
public class RateLimitFilter
        implements ContainerRequestFilter {

    private static final Bucket GENERAL_BUCKET =
            createBucket(
                    120,
                    Duration.ofMinutes(1)
            );

    private static final Bucket UPLOAD_BUCKET =
            createBucket(
                    10,
                    Duration.ofMinutes(1)
            );

    private static final Bucket VERIFY_BUCKET =
            createBucket(
                    20,
                    Duration.ofHours(1)
            );

    private static Bucket createBucket(
            long capacity,
            Duration period) {

        return Bucket.builder()
                .addLimit(limit -> limit
                        .capacity(capacity)
                        .refillIntervally(capacity, period))
                .build();
    }

    @Override
    public void filter(
            ContainerRequestContext context) {

        consumeToken(GENERAL_BUCKET);

        String path = context.getUriInfo()
                .getPath()
                .replaceAll("^/+|/+$", "");

        String method = context.getMethod();

        if ("POST".equals(method)) {

            if ("visuals".equals(path)) {
                consumeToken(UPLOAD_BUCKET);
            }

            if ("verify".equals(path)) {
                consumeToken(VERIFY_BUCKET);
            }
        }
    }

    private void consumeToken(Bucket bucket) {

        ConsumptionProbe probe =
                bucket.tryConsumeAndReturnRemaining(1);

        if (probe.isConsumed()) {
            return;
        }

        long retryAfter = Math.max(
                1L,
                (long) Math.ceil(
                        probe.getNanosToWaitForRefill()
                                / 1_000_000_000.0
                )
        );

        Response response = Response
                .status(429)
                .header("Retry-After", retryAfter)
                .build();

        throw new WebApplicationException(response);
    }
}
