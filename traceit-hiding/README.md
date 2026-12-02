# TraceIT – Part C (image validation, watermark, signature, resilience)

Work log of member **C**: roadmap v2 tasks C-S1.1 to C-S3.3. It covers what was built, how B and A plug it in, the measured results, how the work follows the team's specification (cahier des charges v2.0, recueil des besoins v2.0, cahier conceptuel v1.0), where it does not yet and why, and the concepts each member must be able to explain at the defense.

| Task | What | Main classes | Tests |
|---|---|---|---|
| C-S1.1 | Anti-bomb image gate | `sanitize.ImageSanitizer`, `PngStructure`, `JpegStructure` | `ImageSanitizerTest` (18) |
| C-S1.2 | Bulkhead and timeout | `bulkhead.ImageBulkhead`, `ImageWorkers` | `ImageBulkheadTest` (6) |
| C-S1.3 | Quality metrics | `quality.ImageQuality` (PSNR, SSIM) | `ImageQualityTest` (4) |
| C-S2.1 | Robust watermark W-03, pHash, registration, visible preview W-02 | `watermark.QimDctWatermarkEngine`, `Bch127`, `WatermarkPayload`, `PerceptualHash`, `Registration`, `VisiblePreview`, `KochZhaoWatermark` | `QimDctWatermarkEngineTest` (20, 1 disabled), `CodingTest` (7), `VisiblePreviewTest` (3) |
| C-S2.2 | Ed25519 signature, JCS, certificate | `traceit-crypto`: `signing.Ed25519SigningService`, `Jcs`, `CertificateService`; `tools/verify-certificate` | `Ed25519SigningServiceTest` (6), `JcsTest` (23), `CertificateServiceTest` (5) |
| C-S3.1 | Bench | `traceit-bench`: `BenchRunner`, `Attack`, `SyntheticImages`; `.github/workflows/bench.yml` | `BenchRunnerTest` (2) |
| C-S3.2 | Fragile LSB seal (fail-closed) | `seal.FragileSeal` | `FragileSealTest` (4) |
| C-S3.3 | Tardos simulation, LSB matching | `traceit-bench/tardos/tardos_sim.py`, `stego.LsbMatchingStego` | `LsbMatchingStegoTest` (4) |

Run everything: `mvn -B verify`. A single module: `mvn -B verify -pl traceit-hiding -am`.

At run time, only the JDK is used (`javax.imageio`, `javax.crypto` including the JDK 25 `KDF` API, `java.security`), plus the Jakarta EE API (`provided`). No dependency was added.

**Names of the conception (cahier conceptuel, module `hiding`)** and their classes here: `WatermarkEngine` → `QimDctWatermarkEngine`; `DctQim` → `QimDctWatermarkEngine` + `Dct8`; `Bch127_64` → `Bch127`; `KeyedPermutation` → `KeyStream.permutation` (Fisher–Yates) and `FeistelPermutation`; `StegoEngine` → `LsbMatchingStego`; `ImageSanitizer` and `PHash` (module `library`) → `ImageSanitizer`, `PerceptualHash`; `Registration` (module `forensics`) → `Registration`. `FingerprintEngine` is not written yet (section 11).

---

## 1. C-S1.1 – Anti-bomb image gate (SEC-FICH-01..03, TS-17, TS-27, TS-31, TS-38)

`ImageSanitizer.sanitize(byte[] data, String fileName)` returns a `CleanImage(image, sha256, format, encoded)` or throws `ImageRejectedException`, whose `status()` is 413, 415 or 422. The checks run in the order of pattern PT-11 (Pipes and Filters / CDR), cheapest first:

1. **Size**: `readBounded(in, 10 MiB)` counts bytes while reading and stops at 10 MiB + 1, never trusting `Content-Length`. Result: **413**.
2. **Magic bytes**: PNG `89 50 4E 47 0D 0A 1A 0A` or JPEG `FF D8 FF` only. When a file name is given, its extension must agree with the content (a JPEG renamed `.png` is refused). Result: **415** (SEC-FICH-01).
3. **Dimensions from the header, without decoding** (IHDR / SOF):
   - above 4096 px per side or 16.7 Mpx: **413**;
   - below 256 px: **422**.

   The SEC-FICH-02 case, a 50 000 × 50 000 PNG, is refused 20 times in a row with no significant heap growth (tested).
4. **Structural walk**:
   - PNG: chunk CRCs, IHDR first, IDAT contiguous, IEND last.
   - JPEG: only 8-bit baseline/extended/progressive Huffman with 1 or 3 components, at most 100 scans (a progressive-scan CPU bomb is refused).
   - **Any byte after IEND/EOI: 415** (PNG+ZIP or JPEG+PHP polyglots).
   - An unknown *critical* PNG chunk: 415.
5. **Chunk whitelist (SEC-FICH-03).** Only IHDR, PLTE, tRNS, IDAT and IEND reach the decoder. Other ancillary chunks (tEXt, zTXt, iCCP, eXIf…) are dropped, as are JPEG APP1..APP13, APP15 and COM segments (EXIF, XMP, IPTC, ICC, comments). SEC-FICH-03 is verified by "PNG piégé : charge absente du fichier stocké", and the test checks exactly that.
6. **Decoding with the JDK decoders only** (TS-38): the reader class must be in `com.sun.imageio.plugins.*`. Decoding uses `ImageIO.setUseCache(false)` and a memory stream, ignores metadata, and treats any decoder warning as 422.
7. **Re-encoding by the server** (SEC-CONF-05), then the SHA-256 of the re-encoded bytes.

Messages are constants that never echo the input, and the exceptions carry no stack trace. B maps `status()` to a generic RFC 9457 problem.

## 2. C-S1.2 – Bulkhead (SEC-FICH-05, SEC-RESI-05, PT-10, TS-31, TS-35)

`ImageBulkhead.call(tenant, job)` works as follows:

- a global semaphore bounds the jobs in flight (running + queued), whatever the executor;
- a per-organisation semaphore stops one tenant from filling the pool;
- **admission never waits**: 503 at once;
- **timeout**, after which the job is cancelled;
- permits are released exactly once, even for a job cancelled while still queued.

`ImageWorkers` (CDI) gives:

- `interactive()`: **4 threads + queue of 32, 10 s**, otherwise 503 (SEC-FICH-05); at most 8 jobs per organisation.
- `copies()`: 2 threads + queue of 8, 60 s, at most 2 jobs per organisation (SEC-RESI-05).

The executors are created by A (check the attribute names against the WildFly 42 documentation):

```
/subsystem=ee/managed-executor-service=imageExecutor:add(jndi-name=java:jboss/ee/concurrency/executor/imageExecutor, core-threads=4, max-threads=4, queue-length=32)
/subsystem=ee/managed-executor-service=copyExecutor:add(jndi-name=java:jboss/ee/concurrency/executor/copyExecutor, core-threads=2, max-threads=2, queue-length=8)
```

Until they exist, `java:comp/DefaultManagedExecutorService` is used and the semaphores keep the limits.

## 3. C-S1.3 – Quality

- **PSNR** = 10 log10(255² / MSE) over R, G and B.
- **SSIM** on the BT.601 luminance (8x8 windows, stride 4).

Targets (SEC-MARK-02, OS-04): PSNR ≥ 42 dB and SSIM ≥ 0.98 **with watermark and fingerprint**.

## 4. C-S2.1 – Watermark W-03 and flux D (SEC-MARK-01..03, TS-12)

**As specified by SEC-MARK-01**: DCT 8x8 on the luminance, QIM with Δ = 24 on coefficient **(2,3)**, 64 bits coded **BCH(127,64)**, blocks permuted by K_wm. Coefficient (3,2) stays free for the fingerprint (SEC-FING-02).

- **Message.** 48-bit work id + CRC-16 (`WatermarkPayload.of(workId)`), BCH(127,64) with t = 10. The generator polynomial is computed in GF(2^7). Decoding uses Berlekamp–Massey and Chien search, and fails instead of guessing when there are more than 10 errors.
- **One bit per block (QIM).**
  - The coefficient c = DCT(2,3) of each 8x8 block is put on the lattice 24k (bit 0) or 24k + 12 (bit 1).
  - Extraction picks the nearest lattice, without the original (blind).
  - ΔY is added equally to R, G and B, so the chrominance is unchanged.
  - Thanks to the orthonormal DCT, only that one coefficient is touched.
- **Keyed layout (PT-13).** Blocks are grouped in 12x12-block tiles. The cell-to-bit map is a Fisher–Yates permutation and each cell gets a keyed bit flip, both from HMAC-SHA256 streams of K_wm (`KeyService.derive("watermark", orgId)`, HKDF).
- **Blind reading** (frozen `WatermarkEngine.extract`):
  - the 8x8 grid offset is searched: (0,0) first, then the 4 offsets where the coefficients sit closest to the lattice;
  - then the tile offset is searched (144 hypotheses), each checked by BCH + CRC.

  This covers **JPEG and cropping** with no reference.
- **Flux D: pHash + registration** (cahier des charges, flux D steps 2–4):
  1. `PerceptualHash` (DCT 32x32, 64 bits, Hamming distance ≤ 12) finds the stored visual.
  2. `Registration.extract(engine, suspect, reference, key)` reads blindly first.
  3. Otherwise it brings the suspect back to the reference size (aspect ratio kept within 2 %) and calls `extractInformed`. That method estimates, per tile, the **gain g** by which low-pass processing shrank coefficient (2,3) (g = Σ cₛ·cᵣ / Σ cᵣ²), and divides by g before decoding. The bits still come from the suspect; the reference only gives g.

  This covers **resizing, the median filter and JPEG 70**.
- **Fail-closed.**
  - An undecodable reading returns `Optional.empty()`.
  - `embed` re-reads its own output and throws `WatermarkException` (422) rather than return an unreadable mark (tested on saturated and checkerboard images).

**Full bench** (30 images × 10 keys, JDK 25.0.5, final code):

| Metric | Result | Target (SEC-MARK-02/03) |
|---|---|---|
| PSNR (watermark alone) | mean 48.2 dB, min 46.8 dB | ≥ 42 dB with watermark + fingerprint |
| SSIM (watermark alone) | mean 0.987, min 0.980 | ≥ 0.98 with watermark + fingerprint |
| JPEG 75 / JPEG 70 | 100 % / 100 % | ≥ 95 % |
| resize 50 % / 75 % / 200 % | 100 % / 100 % / 100 % | ≥ 95 % |
| crop 20 % (random position) | 100 % | ≥ 95 % |
| Gaussian noise σ = 2 | 100 % | ≥ 95 % |
| median 3x3 | 100 % | ≥ 90 % |
| false positives (unmarked image read against its marked version) | 0 / 300 | ≤ 1 % |
| pHash finds the original | 100 % for every attack except **crop 20 %: 0.3 %** | – |

Smaller unit-test samples also check JPEG 80–90 (blind) and the abuse story RA-01 read as "JPEG 70 then reduced to 50 %". The images are synthetic; run `BenchRunner --dir <photos>` on real photos before the defense.

**Visible preview (W-02, SEC-MARK-06).** `VisiblePreview.render(img, "Organisation - destinataire")` gives at most 1024 px with a text mosaic at 45°, opacity 35 %, covering the whole image (still present after cropping).

**Warm-up.** `KochZhaoWatermark` (course algorithm) is kept as a tested reference only.

## 5. C-S2.2 – Signature and ownership certificate (W-05, SEC-MARK-04, SEC-NREP-01, SEC-CRYP-06/07)

- **`Ed25519SigningService`** (frozen `SigningService`):
  - The 32-byte RFC 8032 seed is read through `KeyService.secret("ed25519-key")` and wiped after use.
  - The key pair is rebuilt from the seed; the RFC 8032 vectors 1 and 2 prove it.
  - `kid` = `ed25519-` + base64url(SHA-256(raw public key))[0..12 bytes].
  - Rotation: `trust(retiredKey)` keeps old certificates verifiable, and an unknown kid is always refused.
- **`Jcs`**: RFC 8785, tested on the RFC examples and 19 number vectors cross-checked with Python. Parsing is strict.
- **`CertificateService.issue(visualId, sha256, organisationId)`**: `{"certificate":{kid, organisationId, sha256, timestamp, visualId}, "signature": base64url}`. The timestamp is UTC to the second (NTP-synced clock, DE-5).
- **Offline verification**: `java tools/verify-certificate/VerifyCertificate.java certificate.json public-key.pem`. It prints VALID (exit 0) or INVALID (exit 1), uses only the JDK, and re-implements its own small JSON reader. The tests run it as a separate process.
- The same `Jcs` + `Ed25519SigningService` give the signed leak report (F-05, SEC-NREP-01) once B/forensics builds its JSON.

## 6. C-S3.2 – Fragile seal (fail-closed)

`FragileSeal.seal(image, K_st)` writes HMAC-SHA256(K_st, width ‖ height ‖ every pixel byte, with the 256 carrier LSBs set to 0) into 256 LSBs chosen by a keyed Feistel permutation.

- Any changed bit of any pixel breaks it.
- Without the key nobody can recompute the tag or find the carriers.
- PSNR > 60 dB.
- It is applied **after** the robust watermark (tested: both survive), and the result **must be stored as PNG**.
- `verify` returns `true` only for an intact seal; any doubt gives `false`.

## 7. C-S3.1 – Bench (W-06)

```
mvn -B -pl traceit-bench -am package -DskipTests
java -cp traceit-bench/target/classes:traceit-hiding/target/classes \
     tn.supcom.traceit.bench.BenchRunner --images 30 --keys 10 --out traceit-bench/target/bench [--dir photos/] [--strict]
```

(Use `;` instead of `:` in the class path on Windows.)

- Each attack is read **through flux D**: pHash candidate, then `Registration`.
- `report.json` and `report.csv` give:
  - PSNR and SSIM;
  - the recovery rate and the pHash candidate rate for each of the 9 attacks;
  - false positives;
  - latency (mean and p95).
- `--strict` exits with status 1 when a target is missed.
- `.github/workflows/bench.yml` runs every Monday (SEC verification plan: "banc de dissimulation, chaque semaine").

## 8. C-S3.3 – Tardos (preparation) and LSB matching

**Tardos simulation** (`traceit-bench/tardos/tardos_sim.py`, numpy, about 3 s):

- m = 1024, c0 = 3, n = 100;
- arcsine biases truncated at 1/(300·c0), with the symmetric score;
- Z is calibrated on 100 000 innocent scores, then checked on a hold-out set;
- 5 collusion strategies.

| Threshold | Z | Innocent above Z | Colluder caught | Campaigns with an innocent accused |
|---|---|---|---|---|
| ε1 = 10⁻³ per user | 95.2 | ≈ 0.1 % | 100 % | **≈ 9 %** |
| ε1 = 10⁻³ per campaign (ε1/n per user) | 150.1 | 0 | 100 % | 0 / 5000 |

**The team's documents require the campaign threshold.** The code length of the cahier des charges, ℓ = ⌈π² c₀² ln(n/ε₁)⌉ = 1023, puts n/ε₁ in the logarithm: ε₁ is the error of the whole campaign. SEC-FING-03 and OS-02 are verified by "1 000 enquêtes d'innocents → aucune accusation", which the per-user threshold would miss about 90 times. The Java `TardosService` must use Z ≈ 150 and write it in the register before sending (SEC-FING-03).

**LSB matching** (`LsbMatchingStego`, SEC-STEG-01/02/04):

- ±1 embedding on R/G/B along a keyed pseudo-random path;
- ≤ 0.10 bpp, message ≤ 4096 bytes, cover ≥ 512 × 512;
- AES-256-GCM before insertion (sub-key derived by HKDF);
- every failure gives the same empty answer.

The key is K_st in platform mode. Standalone mode (S-02, SEC-STEG-03, Argon2id of a passphrase) is still missing (section 11).

## 9. Integration guide

**For B: flux A (import) and W-04/flux D (verification).**

```java
// POST /visuals - orgId from the SESSION
CleanImage clean = workers.interactive().call(org, () -> sanitizer.sanitize(bytes, fileName));
long phash = PerceptualHash.of(clean.image());               // store with the visual (flux A step 4)
// flux A step 3 / SEC-MARK-04: candidates = visuals with PerceptualHash.matches(phash, stored);
// for each candidate of ANOTHER organisation, Registration.extract(...) with that
// organisation's K_wm -> payload found => 409 OWNERSHIP_CONFLICT
byte[] kwm = keys.derive("watermark", orgIdBytes);
try {
    BufferedImage marked = workers.interactive().call(org,
            () -> watermark.embed(clean.image(), WatermarkPayload.of(workId48), kwm));
    byte[] stored = ImageSanitizer.encode(marked, ImageFormat.PNG);
    SignedCertificate cert = certificates.issue(visualId, sha256Hex(stored), orgId);
    // CryptoService.encrypt(stored, visualId), DB row (with phash), AuditService.record, 201
    // preview: visiblePreview.render(marked, organisationName)
} finally { Arrays.fill(kwm, (byte) 0); }

// POST /verify - binary answer, no score (SEC-MARK-05)
long h = PerceptualHash.of(suspect.image());
// for each stored visual of the caller's organisation with PerceptualHash.matches(h, ...):
//     Registration.extract(engine, suspect.image(), decryptedStoredVisual, kwm)
// none found: engine.extract(suspect.image(), kwm) (a cropped image is not found by pHash)
```

| Exception | HTTP status |
|---|---|
| `ImageRejectedException` | 413, 415 or 422 |
| `OverloadedException` | 503 |
| `WatermarkException` | 422 |

**For A:**

- Store the signing seed (32 random bytes) under `ed25519-key`, or adapt `KeyService` if the key lives in the PKCS#12 key-store `traceit-signing` described in the cahier conceptuel.
- Create the two executors of section 2.
- Until A-S1.4, `DevKeyService` keeps keys in memory: the signing kid changes at every restart.

## 10. Security requirements covered (recueil des besoins v2.0)

| Requirement | Status | Evidence |
|---|---|---|
| SEC-FICH-01, -02, -03 | done | `ImageSanitizerTest` (polyglots 415, 50 000² → 413, trap chunk absent from the stored file) |
| SEC-FICH-05, SEC-RESI-05 | done (pools: A's CLI) | `ImageBulkhead`, `ImageWorkers`, burst test |
| SEC-CONF-05 | done | EXIF test |
| SEC-MARK-01 | done | `QimDctWatermarkEngine` (2,3), Δ 24, BCH(127,64), K_wm permutation |
| SEC-MARK-02 | watermark part done | PSNR 48.2 / SSIM 0.987 alone; to re-measure with the fingerprint |
| SEC-MARK-03 | done (single attacks) | bench 100 %; RA-01 partly, section 11 |
| SEC-MARK-04, -05 | engine side done | pHash + registration + binary `Optional`; 409 and quotas are B's endpoints |
| SEC-MARK-06 | done | `VisiblePreview` |
| SEC-NREP-01 | done for certificates | offline verifier; same tools for the leak report |
| SEC-CRYP-04 | done in C's code | HKDF (`javax.crypto.KDF`) for sub-keys; K_wm/K_st come from `KeyService.derive` |
| SEC-CRYP-06, -07, -08 | done in C's code | kid + `trust`, seeds and sub-keys wiped, `SecureRandom` only, no `java.util.Random` for keys |
| SEC-STEG-01, -02, -04 | done | `LsbMatchingStegoTest` |
| SEC-STEG-03 | platform mode only | standalone Argon2id mode missing |
| SEC-FING-01, -03 | Python reference done | `tardos_sim.py`; Java `TardosService` missing |
| SEC-FING-02, -04, -05 | not started | `FingerprintEngine` missing |

## 11. Gaps, deviations and decisions for the team

1. **RA-01 depends on the order of the attacks.**
   - "JPEG 70 then reduced to 50 %": the owner is found (12/12, tested).
   - "Reduced to 50 % (or 75 %) then JPEG", the usual social-network pipeline: the mark is lost (0/12, even with JPEG 90). After the reduction, coefficient (2,3) becomes a high frequency of the small image and the following JPEG removes it, so no detector can recover it.

   Meeting it needs a lower frequency than (2,3) (for example a second layer on a down-sampled grid with a low-frequency coefficient), which changes SEC-MARK-01 and uses the PSNR/SSIM budget shared with the fingerprint. Per the recueil, a change of algorithm is reviewed by another member and versioned, so **this is a team decision**. The test is present but `@Disabled` with this explanation.
2. **pHash does not survive a 20 % crop** (0.3 % found), so flux D step 2 misses cropped leaks. The blind reading with the organisation's key still finds the watermark (100 %). For the fingerprint, the investigation should also try the visuals of the campaign directly.
3. **Gain compensation** is an addition to the "recalage sur l'original" of the conception. Without it, Δ = 24 on (2,3) gives 0 % after resize and median, and 82 % after JPEG 70 (measured).
4. **FingerprintEngine (F-01..F-04, SEC-FING-02/04/05)** is not written. The roadmap places it after the vertical flow. It must use (3,2), Δ = 24, ≥ 12 blocks per bit, and the same registration and gain compensation.
5. **Standalone steganography (S-02, SEC-STEG-03).** The key must come from Argon2id(passphrase, 64 MiB, t = 3), provided by `Argon2Service` (module crypto, Bouncy Castle). The salt must be stored in clear in the image (for example in keyless fixed positions); this frame is still to be designed.
6. **Fragile seal.** It uses HMAC instead of a plain SHA-256 and masks only the carrier LSBs (section 6).
7. **History.** An earlier version of this branch used a second "canonical" layer on coefficient (3,2) for resizing. It was removed after reading the specification: it took the fingerprint's coefficient and part of its PSNR budget, and the specification asks for pHash + registration instead.

## 12. Concepts to be able to explain

- **Why read the dimensions before decoding?** Decoding allocates width × height × 4 bytes first. A 50 000² PNG is a small file but 10 GB in memory. The header gives the size for free.
- **What is a bulkhead?** Watertight compartments: a flood of uploads gets 503s from a bounded pool, while login, `/health` and the other organisations keep working.
- **Robust vs fragile, and why robust first?** The robust mark answers "whose image is it?" and must survive changes. The fragile seal answers "is it exactly the file we issued?" and must break at the slightest change. The robust embedding would break a seal made before it, while the seal does not disturb the robust mark.
- **PSNR and SSIM.** PSNR measures the pixel error energy: 40 dB is an RMS error of about 2.5 grey levels. SSIM measures the structure seen by the eye.
- **Fail-closed.** An unreadable mark is "undetermined"; a seal check that fails is "broken"; an image that cannot carry the mark gets no certificate.
- **Why Δ = 24?**
  - The largest change of c is 12, so of a pixel 3 grey levels.
  - The decision margin is 6.
  - Δ/2 = 12 is the JPEG-75 step of (2,3), so aligned JPEG 75 maps the lattice onto itself.
  - Its weakness is that QIM is sensitive to gain: blurring shrinks c, hence the gain compensation of flux D.
- **Why a CRC in the message?** BCH can "correct" noise into a wrong valid codeword (probability about 2⁻¹⁵). The CRC-16 makes that 65 536 times rarer, so an unmarked image gives "undetermined", not an accusation.
- **Why pHash, and why it is not a security measure.** It is a search index that is stable under recompression and resizing, used to find the original and the candidates. It is not keyed, can be forged, and does not survive cropping.
- **Why JCS and Ed25519?** JCS fixes one byte string per JSON value, so a signature survives re-serialisation. Ed25519 is deterministic (no nonce to leak), has no parameter to negotiate, and gives 64-byte signatures.
- **Why HMAC/HKDF and not `java.util.Random`?** `Random` is a 48-bit linear generator whose seed is recovered from a few outputs. HMAC-SHA256 and HKDF are PRFs, so the layout stays secret without K_wm (SEC-CRYP-08).
- **Why a campaign-wide Tardos threshold?** With 100 innocents, a 10⁻³ per-user error accuses someone in 9 % of campaigns. The cahier's ln(n/ε₁) and SEC-FING-03's "1 000 investigations, no accusation" both mean ε₁ per campaign.
