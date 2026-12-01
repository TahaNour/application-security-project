package tn.supcom.traceit.api.auth;

import jakarta.security.enterprise.credential.Credential;

public record TotpCredential(
        String code
) implements Credential {

    @Override
    public String toString() {

        return "TotpCredential[REDACTED]";
    }
}
