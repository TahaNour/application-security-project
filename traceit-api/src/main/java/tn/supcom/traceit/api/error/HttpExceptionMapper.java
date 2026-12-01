package tn.supcom.traceit.api.error;

import jakarta.annotation.Priority;
import jakarta.servlet.http.HttpServletRequest;

import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.ExceptionMapper;
import jakarta.ws.rs.ext.Provider;

import java.util.List;

@Provider
@Priority(Priorities.USER - 100)
public class HttpExceptionMapper
        implements ExceptionMapper<WebApplicationException> {

    @Context
    private HttpServletRequest request;

    @Override
    public Response toResponse(
            WebApplicationException exception) {

        int status = exception
                .getResponse()
                .getStatus();

        if (status < 400 || status > 599) {
            return exception.getResponse();
        }

        return GenericExceptionMapper.problem(
                request,
                exception,
                status,
                List.of()
        );
    }
}
