package tn.supcom.traceit.audit;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.sql.Connection;
import java.sql.Statement;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Signed checkpoints: what the chain alone cannot see (deleted tail) and forged checkpoint lines. */
class AuditCheckpointIT extends PgTestSupport {

    @Test void signedCheckpointCatchesTailDeletion(@TempDir Path dir) throws Exception {
        DataSource app = ds("traceit_app", appPw);
        for (int i = 0; i < 10; i++) append(app, ev(i));
        Path file = dir.resolve("cp.log");
        var cps = new CheckpointService(app, file, new Ed25519Signer());
        assertTrue(cps.writeIfNew().isPresent());
        assertTrue(cps.writeIfNew().isEmpty(), "nothing new, no second checkpoint");
        assertTrue(cps.verify().valid());

        try (Connection c = ds(superUser, superPw).getConnection(); Statement s = c.createStatement()) {
            s.execute("ALTER TABLE audit_event DISABLE TRIGGER audit_no_change");
            s.execute("DELETE FROM audit_event WHERE seq = 10");
        }
        assertTrue(verifier.verify(app).valid(), "the chain alone cannot see a deleted tail");
        var r = cps.verify();
        assertFalse(r.valid());
        assertEquals(10, r.brokenSeq());
    }

    @Test void forgedCheckpointSignatureIsRejected(@TempDir Path dir) throws Exception {
        DataSource app = ds("traceit_app", appPw);
        for (int i = 0; i < 5; i++) append(app, ev(i));
        Path file = dir.resolve("cp.log");
        var cps = new CheckpointService(app, file, new Ed25519Signer());
        assertTrue(cps.writeIfNew().isPresent());
        assertTrue(cps.verify().valid());

        String line = Files.readString(file);
        Files.writeString(file, line.replaceFirst("[A-Za-z0-9+/=]+\n$", "AAAA\n"));
        assertFalse(cps.verify().valid());
    }

    static final class Ed25519Signer implements CheckpointSigner {
        final KeyPair kp;
        Ed25519Signer() {
            try { kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair(); }
            catch (Exception e) { throw new IllegalStateException(e); }
        }
        public String kid() { return "test-1"; }
        public byte[] sign(byte[] d) {
            try { Signature s = Signature.getInstance("Ed25519"); s.initSign(kp.getPrivate()); s.update(d); return s.sign(); }
            catch (Exception e) { throw new IllegalStateException(e); }
        }
        public boolean verify(byte[] d, byte[] sig, String kid) {
            try { Signature s = Signature.getInstance("Ed25519"); s.initVerify(kp.getPublic()); s.update(d); return s.verify(sig); }
            catch (Exception e) { return false; }
        }
    }
}
