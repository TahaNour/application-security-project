package tn.supcom.traceit.audit;

import static org.junit.jupiter.api.Assertions.*;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

/** The four roadmap tests of A-S1.2 (chain validity, tampering, append-only, concurrency). */
class AuditChainIT extends PgTestSupport {

    // (a) 1,000 events: chain valid
    @Test void thousandEventsVerifyAsValid() throws Exception {
        DataSource app = ds("traceit_app", appPw);
        assertTrue(verifier.verify(app).valid(), "an empty chain is valid");
        for (int i = 0; i < 1000; i++) append(app, ev(i));
        var r = verifier.verify(app);
        assertTrue(r.valid(), r.reason());
        assertEquals(1000, r.checked());
    }

    // (b) edit by a superuser: detected, both the lazy and the careful attacker
    @Test void superuserEditIsDetected() throws Exception {
        DataSource app = ds("traceit_app", appPw);
        for (int i = 0; i < 50; i++) append(app, ev(i));
        DataSource su = ds(superUser, superPw);
        try (Connection c = su.getConnection(); Statement s = c.createStatement()) {
            s.execute("ALTER TABLE audit_event DISABLE TRIGGER audit_no_change");
            s.execute("UPDATE audit_event SET result = 'OK', actor = 'someone-else' WHERE seq = 25");
        }
        var r = verifier.verify(app);
        assertFalse(r.valid());
        assertEquals(25, r.brokenSeq());

        // Careful attacker also recomputes the hash of row 25: row 26 no longer points to it.
        try (Connection c = su.getConnection()) {
            var row = repo.readBatch(c, 24, 1).get(0);
            byte[] h = HashChain.compute(row.prevHash(), row.tsMicros(), row.actor(), row.action(),
                    row.target(), row.result(), row.ip(), row.correlationId());
            try (var ps = c.prepareStatement("UPDATE audit_event SET hash = ? WHERE seq = 25")) {
                ps.setBytes(1, h);
                ps.executeUpdate();
            }
        }
        r = verifier.verify(app);
        assertFalse(r.valid());
        assertEquals(26, r.brokenSeq());
    }

    // (c) UPDATE / DELETE / TRUNCATE: refused by privileges (app) and by the trigger (owner)
    @Test void updateDeleteTruncateAreRefused() throws Exception {
        DataSource app = ds("traceit_app", appPw);
        append(app, ev(1));
        for (String sql : List.of("UPDATE audit_event SET result = 'X'", "DELETE FROM audit_event", "TRUNCATE audit_event")) {
            try (Connection c = app.getConnection(); Statement s = c.createStatement()) {
                SQLException e = assertThrows(SQLException.class, () -> s.execute(sql), sql);
                assertEquals("42501", e.getSQLState(), "privilege layer must stop traceit_app: " + sql);
            }
            try (Connection c = ds("traceit_migrator", migPw).getConnection(); Statement s = c.createStatement()) {
                SQLException e = assertThrows(SQLException.class, () -> s.execute(sql), sql);
                assertTrue(e.getMessage().contains("ajout seul"), "trigger layer must stop the owner: " + sql);
            }
        }
        assertTrue(verifier.verify(app).valid());
    }

    // (d) several writers in parallel: still one valid chain
    @Test void parallelWritersKeepAValidChain() throws Exception {
        DataSource app = ds("traceit_app", appPw);
        ExecutorService pool = Executors.newFixedThreadPool(8);
        List<Future<?>> fs = new ArrayList<>();
        for (int t = 0; t < 8; t++) {
            final int base = t * 1000;
            fs.add(pool.submit(() -> { for (int i = 0; i < 100; i++) append(app, ev(base + i)); return null; }));
        }
        for (Future<?> f : fs) f.get();
        pool.shutdown();
        var r = verifier.verify(app);
        assertTrue(r.valid(), r.reason());
        assertEquals(800, r.checked());
    }
}
