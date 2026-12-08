package tn.supcom.traceit.audit;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.postgresql.ds.PGSimpleDataSource;

/**
 * Shared setup for the PostgreSQL integration tests (*IT classes, run by failsafe).
 * Needs a real PostgreSQL with the roles of deploy/postgres/01-roles.sql. Environment:
 * TRACEIT_PG_URL, TRACEIT_PG_SUPER_USER, TRACEIT_PG_SUPER_PW, TRACEIT_APP_PW, TRACEIT_MIGRATOR_PW.
 * Without TRACEIT_PG_URL the tests are skipped; the CI "integration" job sets it.
 */
abstract class PgTestSupport {
    static String url, superUser, superPw, appPw, migPw;
    final AuditRepository repo = new AuditRepository();
    final ChainVerifier verifier = new ChainVerifier(repo);

    @BeforeAll static void env() {
        url = System.getenv("TRACEIT_PG_URL");
        assumeTrue(url != null, "TRACEIT_PG_URL not set: integration tests skipped");
        superUser = System.getenv("TRACEIT_PG_SUPER_USER"); superPw = System.getenv("TRACEIT_PG_SUPER_PW");
        appPw = System.getenv("TRACEIT_APP_PW"); migPw = System.getenv("TRACEIT_MIGRATOR_PW");
    }

    static DataSource ds(String user, String pw) {
        PGSimpleDataSource d = new PGSimpleDataSource();
        d.setUrl(url); d.setUser(user); d.setPassword(pw);
        return d;
    }

    /** Recreates the audit table with the REAL migration, as its owner. */
    @BeforeEach void freshSchema() throws Exception {
        String sql = new String(PgTestSupport.class.getResourceAsStream("/db/migration/V1__audit.sql").readAllBytes(),
                StandardCharsets.UTF_8);
        try (Connection c = ds("traceit_migrator", migPw).getConnection(); Statement s = c.createStatement()) {
            s.execute("DROP TABLE IF EXISTS audit_event CASCADE");
            s.execute("DROP FUNCTION IF EXISTS audit_forbid() CASCADE");
            s.execute(sql);
        }
    }

    static AuditEvent ev(int i) {
        return new AuditEvent("user" + i, "LOGIN", "visual:" + i, i % 7 == 0 ? "FAIL" : "OK",
                "10.0.0." + (i % 250 + 1), UUID.randomUUID());
    }

    void append(DataSource d, AuditEvent e) throws SQLException {
        try (Connection c = d.getConnection()) {
            c.setAutoCommit(false);
            repo.append(c, e);
            c.commit();
        }
    }
}
