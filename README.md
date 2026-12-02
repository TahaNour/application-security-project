# application-security-project
This project is about an application PWA/SPA developed by Jakarta EE 11 (WildFly 42 / Java 25).

## Build

```bash
mvn -B verify                                  # every module and every test
mvn -B verify -pl traceit-hiding -am           # a single module
```

Modules: `traceit-crypto`, `traceit-hiding`, `traceit-bench`, `traceit-audit`, `traceit-api`.

## Work done by member

### Member C – Chabchoub Taha Nour (roadmap v2, tasks C-S1.1 to C-S3.3)

Branch `taha/c-hiding-signing`. The full work log (design, measures, integration guide, known limits, concepts to explain at the defense) is in [traceit-hiding/README.md](traceit-hiding/README.md).

| Task | What was built | Where |
|---|---|---|
| C-S1.1 | Anti-bomb image gate: 10 MiB read limit, magic bytes, dimensions read from the header before decoding (50 000² PNG refused with 413), PNG/JPEG structure walk, polyglots refused (415), metadata chunks removed, re-encoding | `traceit-hiding` › `sanitize` |
| C-S1.2 | Bulkhead: global and per-tenant limits, immediate 503 when full, timeout, WildFly managed executors | `traceit-hiding` › `bulkhead` |
| C-S1.3 | Quality metrics PSNR and SSIM | `traceit-hiding` › `quality` |
| C-S2.1 | Robust invisible watermark: DCT 8×8 + QIM (Δ = 24, coefficient (2,3)), BCH(127,64) correcting 10 errors, CRC-16, keyed layout (HKDF + HMAC); blind reading; perceptual hash, registration and gain compensation for the verification flow; visible preview | `traceit-hiding` › `watermark` |
| C-S2.2 | Ed25519 signature (RFC 8032 vectors), JSON canonicalization JCS (RFC 8785), ownership certificate, offline verifier using only the JDK | `traceit-crypto` › `signing`, [tools/verify-certificate](tools/verify-certificate) |
| C-S3.1 | Robustness bench (9 attacks, PSNR/SSIM, false positives) and a weekly GitHub job | `traceit-bench`, `.github/workflows/bench.yml` |
| C-S3.2 | Fragile LSB seal, fail-closed | `traceit-hiding` › `seal` |
| C-S3.3 | Tardos fingerprint simulation (threshold choice), LSB-matching steganography with AES-256-GCM | `traceit-bench/tardos`, `traceit-hiding` › `stego` |

**Measured results** (bench: 30 images × 10 keys, synthetic images):

- Quality: PSNR mean 48.2 dB (min 46.8 dB), SSIM mean 0.987 (target 42 dB / 0.98).
- Robustness: 100 % of watermarks recovered after JPEG 70–90, 20 % crop, resize 0.5 / 0.75 / 2.0, median filter, noise.
- False positives: 0 out of 300 unmarked reads.
- Tests: about 120 automated tests, `mvn -B verify` passes. No new runtime dependency (JDK + Jakarta EE API only).

**Known limits and open team decisions** (detail in section 11 of the work log):

- Abuse story RA-01 in the order "reduced to 50 % then JPEG 70" is not recovered with the parameters fixed by SEC-MARK-01. The order "JPEG 70 then reduced" is recovered.
- Tardos threshold: ε₁ = 10⁻³ per user wrongly accuses an innocent in about 9 % of campaigns; Z ≈ 150 (ε₁ per campaign) is proposed.
- Still to do: `FingerprintEngine` (sprint 3), standalone steganography mode (needs B's `Argon2Service`), wiring into `POST /visuals` and `POST /verify` with B.

AI use for this part is declared in [ATTRIBUTION.md](ATTRIBUTION.md), section 3.1.
