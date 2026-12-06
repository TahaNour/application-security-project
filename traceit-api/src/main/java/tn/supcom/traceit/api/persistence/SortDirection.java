package tn.supcom.traceit.api.persistence;

import jakarta.ws.rs.BadRequestException;

public enum SortDirection {

    ASC,
    DESC;

    public static SortDirection fromParameter(
            String value) {

        if (value == null) {
            throw new BadRequestException();
        }

        return switch (value) {

            case "ASC" -> ASC;

            case "DESC" -> DESC;

            default ->
                    throw new BadRequestException();
        };
    }
}

