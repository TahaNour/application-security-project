package tn.supcom.traceit.api.persistence;

import jakarta.ws.rs.BadRequestException;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SortDirectionTest {

    @Test
    void acceptsAscendingOrder() {

        assertEquals(
                SortDirection.ASC,
                SortDirection.fromParameter("ASC")
        );
    }

    @Test
    void acceptsDescendingOrder() {

        assertEquals(
                SortDirection.DESC,
                SortDirection.fromParameter("DESC")
        );
    }

    @Test
    void rejectsUnknownValue() {

        assertThrows(
                BadRequestException.class,
                () -> SortDirection.fromParameter(
                        "INVALID"
                )
        );
    }

    @Test
    void rejectsNullValue() {

        assertThrows(
                BadRequestException.class,
                () -> SortDirection.fromParameter(null)
        );
    }

    @Test
    void rejectsEmptyValue() {

        assertThrows(
                BadRequestException.class,
                () -> SortDirection.fromParameter("")
        );
    }

    @Test
    void rejectsBlankValue() {

        assertThrows(
                BadRequestException.class,
                () -> SortDirection.fromParameter("   ")
        );
    }

    @Test
    void rejectsUnexpectedLowercaseValue() {

        assertThrows(
                BadRequestException.class,
                () -> SortDirection.fromParameter("asc")
        );
    }

    @Test
    void rejectsAdditionalQueryExpression() {

        assertThrows(
                BadRequestException.class,
                () -> SortDirection.fromParameter(
                        "ASC NULLS FIRST"
                )
        );
    }

    @Test
    void rejectsUnexpectedFieldName() {

        assertThrows(
                BadRequestException.class,
                () -> SortDirection.fromParameter(
                        "organisationId"
                )
        );
    }

    @Test
    void invalidParameterReturnsHttp400() {

        BadRequestException exception =
                assertThrows(
                        BadRequestException.class,
                        () -> SortDirection.fromParameter(
                                "INVALID"
                        )
                );

        assertEquals(
                400,
                exception.getResponse().getStatus()
        );
    }
}
