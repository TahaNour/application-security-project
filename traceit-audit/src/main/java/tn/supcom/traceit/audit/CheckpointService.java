package tn.supcom.traceit.audit;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import javax.sql.DataSource;

/**
 * Signed checkpoints (SEC-NREP-03). The trigger and REVOKE stop the application; only a signature
 * stored OUTSIDE the database stops whoever owns the database (DBA, superuser, owner role).
 */
public final class CheckpointService {
    private final DataSource ds;
    private final Path file;
    private final CheckpointSigner signer;

    public CheckpointService(DataSource ds, Path file, CheckpointSigner signer) {
        this.ds = ds; this.file = file; this.signer = signer;
    }

    /** Signs the current head, unless the last checkpoint already covers it. */
    public synchronized Optional<Checkpoint> writeIfNew() throws SQLException, IOException {
        long seq; byte[] hash;
        try (Connection c = ds.getConnection();
             PreparedStatement q = c.prepareStatement("SELECT seq, hash FROM audit_event ORDER BY seq DESC LIMIT 1");
             ResultSet rs = q.executeQuery()) {
            if (!rs.next()) return Optional.empty();
            seq = rs.getLong(1); hash = rs.getBytes(2);
        }
        List<Checkpoint> existing = readAll();
        if (!existing.isEmpty() && existing.get(existing.size() - 1).seq() >= seq) return Optional.empty();

        String hex = HexFormat.of().formatHex(hash);
        String ts = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
        Checkpoint unsigned = new Checkpoint(seq, hex, ts, signer.kid(), new byte[0]);
        Checkpoint cp = new Checkpoint(seq, hex, ts, signer.kid(), signer.sign(unsigned.payload()));

        if (Files.notExists(file)) {
            try {
                Files.createFile(file, java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rw-------")));
            } catch (UnsupportedOperationException e) {   // non-POSIX file system (dev on Windows)
                Files.createFile(file);
            }
        }
        Files.writeString(file, cp.toLine() + "\n", StandardCharsets.UTF_8,
                StandardOpenOption.APPEND, StandardOpenOption.SYNC);
        return Optional.of(cp);
    }

    /** Every checkpoint must carry a valid signature AND match a row still present in the table. */
    public ChainVerifier.Result verify() throws SQLException, IOException {
        long checked = 0;
        for (Checkpoint cp : readAll()) {
            if (!signer.verify(cp.payload(), cp.signature(), cp.kid())) {
                return new ChainVerifier.Result(false, checked, cp.seq(), "checkpoint signature invalid");
            }
            byte[] dbHash = null;
            try (Connection c = ds.getConnection();
                 PreparedStatement q = c.prepareStatement("SELECT hash FROM audit_event WHERE seq = ?")) {
                q.setLong(1, cp.seq());
                try (ResultSet rs = q.executeQuery()) { if (rs.next()) dbHash = rs.getBytes(1); }
            }
            if (dbHash == null) {
                return new ChainVerifier.Result(false, checked, cp.seq(), "row covered by a checkpoint was deleted");
            }
            if (!MessageDigest.isEqual(dbHash, HexFormat.of().parseHex(cp.hashHex()))) {
                return new ChainVerifier.Result(false, checked, cp.seq(), "row differs from its checkpoint");
            }
            checked++;
        }
        return new ChainVerifier.Result(true, checked, -1, "ok");
    }

    private List<Checkpoint> readAll() throws IOException {
        List<Checkpoint> out = new ArrayList<>();
        if (Files.notExists(file)) return out;
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            if (!line.isBlank()) out.add(Checkpoint.parse(line));
        }
        return out;
    }
}
