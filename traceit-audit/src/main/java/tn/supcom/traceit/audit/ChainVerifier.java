package tn.supcom.traceit.audit;

import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import javax.sql.DataSource;

/** Recomputes every link. Reads by key (seq) in batches: no long transaction, no big result set. */
public final class ChainVerifier {
    private static final int BATCH = 1000;
    private final AuditRepository repo;

    public ChainVerifier(AuditRepository repo) { this.repo = repo; }

    public record Result(boolean valid, long checked, long brokenSeq, String reason) {
        static Result ok(long n) { return new Result(true, n, -1, "ok"); }
        static Result broken(long n, long seq, String why) { return new Result(false, n, seq, why); }
    }

    public Result verify(DataSource ds) throws SQLException {
        byte[] expectedPrev = HashChain.GENESIS;
        long after = 0, checked = 0;
        while (true) {
            List<AuditRepository.Row> batch;
            try (Connection c = ds.getConnection()) {
                batch = repo.readBatch(c, after, BATCH);
            }
            if (batch.isEmpty()) return Result.ok(checked);
            for (AuditRepository.Row r : batch) {
                if (!MessageDigest.isEqual(expectedPrev, r.prevHash())) {
                    return Result.broken(checked, r.seq(), "prev_hash does not match the previous row");
                }
                byte[] h = HashChain.compute(r.prevHash(), r.tsMicros(), r.actor(), r.action(),
                        r.target(), r.result(), r.ip(), r.correlationId());
                if (!MessageDigest.isEqual(h, r.hash())) {
                    return Result.broken(checked, r.seq(), "row content does not match its hash");
                }
                expectedPrev = r.hash();
                after = r.seq();
                checked++;
            }
        }
    }
}
