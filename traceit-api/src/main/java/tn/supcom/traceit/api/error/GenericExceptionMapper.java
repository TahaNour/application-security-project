package tn.supcom.traceit.api.error;

import jakarta.servlet.http.HttpServletRequest;

import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.ExceptionMapper;
import jakarta.ws.rs.ext.Provider;

import tn.supcom.traceit.audit.LogSanitizer;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.logging.Logger;

@Provider
public class GenericExceptionMapper
        implements ExceptionMapper<Throwable> {

    private static final Logger LOGGER =
            Logger.getLogger(
                    GenericExceptionMapper.class.getName()
            );

    private static final String CORRELATION_ATTRIBUTE =
            "traceit.correlationId";

    @Context
    private HttpServletRequest request;

    @Override
    public Response toResponse(Throwable exception) {

        if (exception instanceof WebApplicationException web) {

            int status = web.getResponse().getStatus();

            if (status < 400 || status > 599) {
                return web.getResponse();
            }

            return problem(
                    request, exception, status, List.of()
            );
        }

        return problem(
                request, exception, 500, List.of()
        );
    }

    static Response problem(
            HttpServletRequest request,
            Throwable exception,
            int status,
            List<String> fields) {

        UUID correlationId = getCorrelationId(request);

        ProblemDetail problem = new ProblemDetail(
                "about:blank",
                getTitle(status),
                status,
                "urn:uuid:" + correlationId,
                correlationId
        );

        logException(exception, correlationId);

        Object entity = problem;

        if (status == 400 && !fields.isEmpty()) {

            Map<String, Object> body =
                    new LinkedHashMap<>();

            body.put("type", problem.type());
            body.put("title", problem.title());
            body.put("status", problem.status());
            body.put("instance", problem.instance());
            body.put(
                    "correlationId",
                    problem.correlationId().toString()
            );
            body.put("fields", fields);

            entity = body;
        }

        Response.ResponseBuilder builder = Response
                .status(status)
                .type("application/problem+json")
                .header(
                        "X-Correlation-Id",
                        correlationId.toString()
                )
                .header("Cache-Control", "no-store")
                .header("X-Content-Type-Options", "nosniff")
                .entity(entity);

        if (exception instanceof WebApplicationException web) {

            for (String header : List.of(
                    "WWW-Authenticate",
                    "Allow",
                    "Retry-After"
            )) {

                for (Object value : web.getResponse()
                        .getHeaders()
                        .getOrDefault(header, List.of())) {

                    builder.header(header, value);
                }
            }
        }

        return builder.build();
    }

    private static UUID getCorrelationId(
            HttpServletRequest request) {

        Object existing = request.getAttribute(
                CORRELATION_ATTRIBUTE
        );

        if (existing instanceof UUID uuid) {
            return uuid;
        }

        UUID generated = UUID.randomUUID();

        request.setAttribute(
                CORRELATION_ATTRIBUTE,
                generated
        );

        return generated;
    }

    private static void logException(
            Throwable exception,
            UUID correlationId) {

        String exceptionType = LogSanitizer.clean(
                exception.getClass().getName()
        );

        LOGGER.warning(
                "correlationId=" + correlationId
                        + " exceptionType=" + exceptionType
        );

        for (StackTraceElement element :
                exception.getStackTrace()) {

            LOGGER.fine(
                    "correlationId=" + correlationId
                            + " frame="
                            + LogSanitizer.clean(element.toString())
            );
        }
    }

    private static String getTitle(int status) {

        return switch (status) {

            case 400 -> "Bad Request";
            case 401 -> "Unauthorized";
            case 403 -> "Forbidden";
            case 404 -> "Not Found";
            case 405 -> "Method Not Allowed";
            case 409 -> "Conflict";
            case 413 -> "Content Too Large";
            case 415 -> "Unsupported Media Type";
            case 429 -> "Too Many Requests";
            case 500 -> "Internal Server Error";
            case 503 -> "Service Unavailable";

            default -> {

                Response.Status known =
                        Response.Status.fromStatusCode(status);

                yield known != null
                        ? known.getReasonPhrase()
                        : "HTTP Error";
            }
        };
    }
}