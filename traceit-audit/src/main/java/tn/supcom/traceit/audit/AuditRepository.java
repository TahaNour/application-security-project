package tn.supcom.traceit.audit;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/** Plain JDBC, no Jakarta dependency: unit-testable against a real PostgreSQL. */
public final class AuditRepository {
    /** Arbitrary constant: all writers serialise on the same advisory lock. */
    private static final long CHAIN_LOCK = 0x5452414345495401L;

    public record Row(long seq, long tsMicros, String actor, String action, String target,
                      String result, String ip, UUID correlationId, byte[] prevHash, byte[] hash) {}

    /**
     * Appends one link INSIDE the caller's transaction (the caller commits/rolls back).
     * Must stay under READ COMMITTED: after waiting for the lock, the SELECT below has to see the
     * predecessor committed in the meantime. Do this as late as possible in the business
     * transaction, because the lock is held until that transaction ends.
     */
    public long append(Connection c, AuditEvent e) throws SQLException {
        String actor = LogSanitizer.clean(require(e.actor(), "actor"));
        String action = LogSanitizer.clean(require(e.action(), "action"));
        String target = LogSanitizer.clean(e.target());
        String result = LogSanitizer.clean(require(e.result(), "result"));
        UUID cid = require(e.correlationId(), "correlationId");
        String ip = HashChain.ipBytes(e.ip()) == null ? null : e.ip().trim();   // invalid IP => none

        try (PreparedStatement lock = c.prepareStatement("SELECT pg_advisory_xact_lock(?)")) {
            lock.setLong(1, CHAIN_LOCK);
            lock.execute();
        }
        byte[] prev = HashChain.GENESIS;
        try (PreparedStatement q = c.prepareStatement("SELECT hash FROM audit_event ORDER BY seq DESC LIMIT 1");
             ResultSet rs = q.executeQuery()) {
            if (rs.next()) prev = rs.getBytes(1);
        }
        long micros = HashChain.micros(Instant.now());
        byte[] hash = HashChain.compute(prev, micros, actor, action, target, result, ip, cid);

        try (PreparedStatement ins = c.prepareStatement(
                "INSERT INTO audit_event (ts, actor, action, target, result, ip, correlation_id, prev_hash, hash) "
              + "VALUES (?, ?, ?, ?, ?, ?::inet, ?, ?, ?) RETURNING seq")) {
            ins.setObject(1, OffsetDateTime.ofInstant(HashChain.fromMicros(micros), ZoneOffset.UTC));
            ins.setString(2, actor);
            ins.setString(3, action);
            if (target == null) ins.setNull(4, Types.VARCHAR); else ins.setString(4, target);
            ins.setString(5, result);
            if (ip == null) ins.setNull(6, Types.VARCHAR); else ins.setString(6, ip);
            ins.setObject(7, cid);
            ins.setBytes(8, prev);
            ins.setBytes(9, hash);
            try (ResultSet rs = ins.executeQuery()) {
                rs.next();
                return rs.getLong(1);
            }
        }
    }

    public List<Row> readBatch(Connection c, long afterSeq, int limit) throws SQLException {
        try (PreparedStatement q = c.prepareStatement(
                "SELECT seq, ts, actor, action, target, result, host(ip) AS ip, correlation_id, prev_hash, hash "
              + "FROM audit_event WHERE seq > ? ORDER BY seq LIMIT ?")) {
            q.setLong(1, afterSeq);
            q.setInt(2, limit);
            List<Row> rows = new ArrayList<>();
            try (ResultSet rs = q.executeQuery()) {
                while (rs.next()) {
                    OffsetDateTime ts = rs.getObject("ts", OffsetDateTime.class);
                    rows.add(new Row(rs.getLong("seq"), HashChain.micros(ts.toInstant()),
                            rs.getString("actor"), rs.getString("action"), rs.getString("target"),
                            rs.getString("result"), rs.getString("ip"),
                            rs.getObject("correlation_id", UUID.class),
                            rs.getBytes("prev_hash"), rs.getBytes("hash")));
                }
            }
            return rows;
        }
    }

    private static <T> T require(T v, String name) {
        if (v == null) throw new IllegalArgumentException("audit event without " + name);
        return v;
    }
}
