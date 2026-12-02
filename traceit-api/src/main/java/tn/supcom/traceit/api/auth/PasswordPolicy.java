package tn.supcom.traceit.api.auth;

import java.io.IOException;

import java.nio.charset.StandardCharsets;

import java.nio.file.Files;
import java.nio.file.Path;

import java.util.HashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

public class PasswordPolicy {

    private static final int MIN_LENGTH = 12;

    private static final int MAX_LENGTH = 128;

    private final Set<String> commonPasswords;

    PasswordPolicy(Set<String> commonPasswords) {

        this.commonPasswords = Set.copyOf(
                Objects.requireNonNull(commonPasswords)
        );
    }

    public static PasswordPolicy load(Path file)
            throws IOException {

        Set<String> passwords = new HashSet<>(
                Files.readAllLines(
                        file,
                        StandardCharsets.UTF_8
                )
        );

        passwords.remove("");

        if (passwords.size() < 100_000) {

            throw new IllegalStateException(
                    "Incomplete common password blocklist"
            );
        }

        return new PasswordPolicy(passwords);
    }

    public boolean isValid(
            String password,
            String email) {

        if (password == null
                || email == null
                || email.isBlank()) {

            return false;
        }

        int length = password.codePointCount(
                0,
                password.length()
        );

        if (length < MIN_LENGTH
                || length > MAX_LENGTH) {

            return false;
        }

        if (commonPasswords.contains(password)) {

            return false;
        }

        String normalizedEmail =
                email.toLowerCase(Locale.ROOT);

        String normalizedPassword =
                password.toLowerCase(Locale.ROOT);

        return !normalizedPassword.contains(
                normalizedEmail
        );
    }
}

