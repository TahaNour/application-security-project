package tn.supcom.traceit.crypto.signing;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CertificateServiceTest {

    private static final String SHA = "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b";
    private static final UUID VISUAL = UUID.fromString("6f1c2b8e-4a5d-4c3b-9e2f-1a2b3c4d5e6f");
    private static final UUID ORG = UUID.fromString("0d9e8f7a-6b5c-4d3e-8f1a-2b3c4d5e6f70");

    private final Ed25519SigningService signer =
            Ed25519SigningServiceTest.service("0505050505050505050505050505050505050505050505050505050505050505");
    private final CertificateService service = new CertificateService(signer,
            Clock.fixed(Instant.parse("2026-12-01T10:15:30.123Z"), ZoneOffset.UTC));

    @Test
    void issuedCertificateVerifiesAndSurvivesItsJsonForm() {
        SignedCertificate signed = service.issue(VISUAL, SHA.toUpperCase(), ORG);
        assertEquals("2026-12-01T10:15:30Z", signed.certificate().timestamp());
        assertEquals(SHA, signed.certificate().sha256());
        assertEquals(signer.currentKid(), signed.certificate().kid());
        assertTrue(service.verify(signed));
        assertTrue(service.verify(SignedCertificate.parse(signed.toJson())));
    }

    @Test
    void anyModifiedFieldBreaksTheSignature() {
        SignedCertificate s = service.issue(VISUAL, SHA, ORG);
        OwnershipCertificate c = s.certificate();
        String otherSha = "0" + SHA.substring(1);
        String otherUuid = UUID.randomUUID().toString();
        assertFalse(service.verify(new SignedCertificate(new OwnershipCertificate(otherUuid, c.sha256(), c.organisationId(), c.timestamp(), c.kid()), s.signature())));
        assertFalse(service.verify(new SignedCertificate(new OwnershipCertificate(c.visualId(), otherSha, c.organisationId(), c.timestamp(), c.kid()), s.signature())));
        assertFalse(service.verify(new SignedCertificate(new OwnershipCertificate(c.visualId(), c.sha256(), otherUuid, c.timestamp(), c.kid()), s.signature())));
        assertFalse(service.verify(new SignedCertificate(new OwnershipCertificate(c.visualId(), c.sha256(), c.organisationId(), "2027-01-01T00:00:00Z", c.kid()), s.signature())));
        assertFalse(service.verify(new SignedCertificate(c, "not-base64!")));
    }

    @Test
    void memberOrderAndWhitespaceDoNotMatter() {
        SignedCertificate s = service.issue(VISUAL, SHA, ORG);
        OwnershipCertificate c = s.certificate();
        String reordered = "{ \"signature\": \"" + s.signature() + "\",\n  \"certificate\": {"
                + "\"timestamp\":\"" + c.timestamp() + "\", \"kid\":\"" + c.kid() + "\","
                + "\"sha256\":\"" + c.sha256() + "\", \"organisationId\":\"" + c.organisationId() + "\","
                + "\"visualId\":\"" + c.visualId() + "\"} }";
        assertTrue(service.verify(SignedCertificate.parse(reordered)));
    }

    @Test
    void malformedCertificatesAreRefusedAtParsing() {
        assertThrows(IllegalArgumentException.class, () -> SignedCertificate.parse("{\"certificate\":{},\"signature\":\"x\"}"));
        assertThrows(IllegalArgumentException.class, () -> new OwnershipCertificate(VISUAL.toString(), "abc", ORG.toString(), "2026-12-01T10:15:30Z", "k"));
        assertThrows(IllegalArgumentException.class, () -> new OwnershipCertificate(VISUAL.toString(), SHA, ORG.toString(), "yesterday", "k"));
    }

    /** SEC-NREP-01: the stand-alone tool verifies with the public key only. */
    @Test
    void theOfflineVerifierAcceptsAGenuineCertificateAndRejectsAForgery(@TempDir Path dir) throws Exception {
        Path tool = Path.of("..", "tools", "verify-certificate", "VerifyCertificate.java").toAbsolutePath().normalize();
        assertTrue(Files.exists(tool), "tool not found: " + tool);
        Path key = Files.writeString(dir.resolve("public-key.pem"), signer.publicKeyPem(), StandardCharsets.US_ASCII);

        SignedCertificate genuine = service.issue(VISUAL, SHA, ORG);
        Path good = Files.writeString(dir.resolve("good.json"), genuine.toJson(), StandardCharsets.UTF_8);
        assertEquals(0, run(tool, good, key));

        String forgedJson = genuine.toJson().replace(ORG.toString(), "11111111-2222-4333-8444-555555555555");
        Path forged = Files.writeString(dir.resolve("forged.json"), forgedJson, StandardCharsets.UTF_8);
        assertEquals(1, run(tool, forged, key));

        Ed25519SigningService otherSigner =
                Ed25519SigningServiceTest.service("0606060606060606060606060606060606060606060606060606060606060606");
        Path otherKey = Files.writeString(dir.resolve("other.pem"), otherSigner.publicKeyPem(), StandardCharsets.US_ASCII);
        assertEquals(1, run(tool, good, otherKey));
    }

    private static int run(Path tool, Path certificate, Path key) throws Exception {
        String java = ProcessHandle.current().info().command().orElse("java");
        Process process = new ProcessBuilder(java, tool.toString(), certificate.toString(), key.toString())
                .redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(process.waitFor(60, TimeUnit.SECONDS), "verifier did not finish");
        System.out.println("[VerifyCertificate] " + output.strip());
        return process.exitValue();
    }
}
