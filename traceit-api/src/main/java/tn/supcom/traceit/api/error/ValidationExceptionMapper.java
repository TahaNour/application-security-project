package tn.supcom.traceit.api.error;

import jakarta.annotation.Priority;
import jakarta.servlet.http.HttpServletRequest;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.ConstraintViolationException;
import jakarta.validation.ElementKind;
import jakarta.validation.Path;

import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.ExceptionMapper;
import jakarta.ws.rs.ext.Provider;

import java.util.List;
import java.util.Set;
import java.util.TreeSet;

@Provider
@Priority(Priorities.USER - 100)
public class ValidationExceptionMapper
        implements ExceptionMapper<ConstraintViolationException> {

    @Context
    private HttpServletRequest request;

    @Override
    public Response toResponse(
            ConstraintViolationException exception) {

        Set<String> fields = new TreeSet<>();

        boolean inputValidation = true;

        if (exception.getConstraintViolations().isEmpty()) {
            inputValidation = false;
        }

        for (ConstraintViolation<?> violation :
                exception.getConstraintViolations()) {

            boolean parameter = false;
            boolean returnValue = false;
            String fieldName = null;

            for (Path.Node node :
                    violation.getPropertyPath()) {

                if (node.getKind() == ElementKind.PARAMETER
                        || node.getKind()
                        == ElementKind.CROSS_PARAMETER) {

                    parameter = true;
                }

                if (node.getKind() == ElementKind.RETURN_VALUE) {
                    returnValue = true;
                }

                if (node.getKind() == ElementKind.PROPERTY) {
                    fieldName = node.getName();
                }
            }

            if (!parameter || returnValue) {
                inputValidation = false;
            }

            if (fieldName != null
                    && fieldName.matches(
                            "[A-Za-z_][A-Za-z0-9_]{0,79}"
                    )) {

                fields.add(fieldName);
            }
        }

        if (!inputValidation) {

            return GenericExceptionMapper.problem(
                    request,
                    exception,
                    500,
                    List.of()
            );
        }

        return GenericExceptionMapper.problem(
                request,
                exception,
                400,
                List.copyOf(fields)
        );
    }
}
