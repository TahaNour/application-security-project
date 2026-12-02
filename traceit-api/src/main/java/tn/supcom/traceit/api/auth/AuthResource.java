package tn.supcom.traceit.api.auth;

import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;

import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;

import jakarta.json.Json;

import jakarta.security.enterprise.AuthenticationException;
import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.security.enterprise.SecurityContext;

import jakarta.security.enterprise.authentication.mechanism.http
        .AuthenticationParameters;

import jakarta.security.enterprise.credential.Credential;
import jakarta.security.enterprise.credential.UsernamePasswordCredential;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;

import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import tn.supcom.traceit.api.dto.LoginRequest;

import java.util.Map;

@Path("/auth")
@DenyAll
@RequestScoped
@Produces(MediaType.APPLICATION_JSON)
public class AuthResource {

    @Inject
    SecurityContext securityContext;

    @Context
    HttpServletRequest request;

    @Context
    HttpServletResponse response;

    @GET
    @Path("/csrf")
    @PermitAll
    public Response csrf() {

        HttpSession session =
                request.getSession(true);

        String token =
                TraceItAuthMechanism.csrfToken(
                        session, false
                );

        return Response.ok(
                Map.of("csrfToken", token)
        )
                .header("Cache-Control", "no-store")
                .build();
    }

    @POST
    @Path("/login")
    @PermitAll
    @Consumes(MediaType.APPLICATION_JSON)
    public void login(
            @NotNull @Valid LoginRequest login)
            throws AuthenticationException {

        UsernamePasswordCredential credential =
                new UsernamePasswordCredential(
                        login.email(),
                        login.password()
                );

        try {

            authenticate(credential);

        } finally {

            credential.clearCredential();
        }
    }

    @POST
    @Path("/totp")
    @PermitAll
    @Consumes(MediaType.APPLICATION_JSON)
    public void totp(
            @NotNull TotpRequest totp)
            throws AuthenticationException {

        authenticate(
                new TotpCredential(totp.code())
        );
    }

    private void authenticate(Credential credential)
            throws AuthenticationException {

        AuthenticationStatus status =
                securityContext.authenticate(
                        request,
                        response,
                        AuthenticationParameters
                                .withParams()
                                .credential(credential)
                );

        if (response.isCommitted()) {

            return;
        }

        HttpSession session =
                request.getSession(false);

        if (status == AuthenticationStatus.SUCCESS
                && session != null
                && session.getAttribute(
                        TraceItAuthMechanism
                                .AUTHENTICATED_ATTRIBUTE
                ) != null) {

            String csrfToken =
                    TraceItAuthMechanism.csrfToken(
                            session, false
                    );

            TraceItAuthMechanism.writeJson(
                    response,
                    200,
                    "application/json",
                    Json.createObjectBuilder()
                            .add(
                                    "state",
                                    "AUTHENTICATED"
                            )
                            .add(
                                    "csrfToken",
                                    csrfToken
                            )
                            .build()
            );

            return;
        }

        TraceItAuthMechanism.problem(
                request,
                response,
                401
        );
    }

    public record TotpRequest(String code) {

        @Override
        public String toString() {

            return "TotpRequest[REDACTED]";
        }
    }
}
