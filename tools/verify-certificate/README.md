# Offline certificate verification (SEC-NREP-01)

Checks a TraceIT ownership certificate with the public key only, without the TraceIT server, without network access and without TraceIT code. Only a JDK (17 or later) is needed.

```
java VerifyCertificate.java certificate.json public-key.pem
```

| Output | Exit code |
|---|---|
| `VALID` followed by the certificate fields | 0 |
| `INVALID: <reason>` (modified field, wrong key, bad signature, malformed file) | 1 |
| usage or I/O error | 2 |

The tool:

1. reads `{"certificate": {...}, "signature": "<base64url>"}`;
2. checks that the certificate has exactly the five string fields `visualId`, `sha256`, `organisationId`, `timestamp`, `kid`;
3. checks that `kid` matches the given public key;
4. recomputes the RFC 8785 (JCS) canonical form;
5. verifies the Ed25519 signature.

The public key is exported by the server with `Ed25519SigningService.publicKeyPem()`. Design and rationale: [`traceit-hiding/README.md`](../../traceit-hiding/README.md), section 5.
