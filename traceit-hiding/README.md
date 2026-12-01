# TraceIT – Part C (image validation, watermark, signature, resilience)

Work log of member **C**: roadmap v2 tasks C-S1.1 to C-S3.3. It covers what was built, how B and A plug it in, the measured results, where we deviated from the roadmap and why, and the concepts each member must be able to explain at the defense.

| Task | What | Main classes | Tests |
|---|---|---|---|
| C-S1.1 | Anti-bomb image gate | `sanitize.ImageSanitizer`, `PngStructure`, `JpegStructure` | `ImageSanitizerTest` (17) |
| C-S1.2 | Bulkhead and timeout | `bulkhead.ImageBulkhead`, `ImageWorkers` | `ImageBulkheadTest` (6) |
| C-S1.3 | Quality metrics | `quality.ImageQuality` (PSNR, SSIM) | `ImageQualityTest` (4) |
| C-S2.1 | Robust watermark DCT 8x8 + QIM + BCH | `watermark.QimDctWatermarkEngine`, `Bch127`, `WatermarkPayload`, `KochZhaoWatermark` | `QimDctWatermarkEngineTest` (15), `CodingTest` (7) |
| C-S2.2 | Ed25519 signature, JCS, certificate | `traceit-crypto`: `signing.Ed25519SigningService`, `Jcs`, `CertificateService`; `tools/verify-certificate` | `Ed25519SigningServiceTest` (6), `JcsTest` (23), `CertificateServiceTest` (5) |
| C-S3.1 | Bench | `traceit-bench`: `BenchRunner`, `Attack`, `SyntheticImages`; `.github/workflows/bench.yml` | `BenchRunnerTest` (2) |
| C-S3.2 | Fragile LSB seal (fail-closed) | `seal.FragileSeal` | `FragileSealTest` (4) |
| C-S3.3 | Tardos simulation, LSB matching | `traceit-bench/tardos/tardos_sim.py`, `stego.LsbMatchingStego` | `LsbMatchingStegoTest` (4) |

Run everything: `mvn -B verify` (the C tests take about 10 s). A single module: `mvn -B verify -pl traceit-hiding -am`.

At run time, only the JDK is used (`javax.imageio`, `javax.crypto`, `java.security`), plus the Jakarta EE API (`provided`). No dependency was added.

---

## 1. C-S1.1 – Anti-bomb image gate

`ImageSanitizer.sanitize(byte[] data, String fileName)` returns a `CleanImage(image, sha256, format, encoded)` or throws `ImageRejectedException`, whose `status()` is 413, 415 or 422. The order of the checks is mandatory, from the cheapest to the most expensive:

1. **Size**: `readBounded(in, 10 MiB)` counts bytes while reading and stops at 10 MiB + 1. `Content-Length` is never trusted. Result: **413**.
2. **Magic bytes**: PNG `89 50 4E 47 0D 0A 1A 0A` or JPEG `FF D8 FF`, and nothing else. When a file name is given, its extension must agree with the content (a JPEG renamed `.png` is refused). Result: **415**.
3. **Dimensions from the header, without decoding**: IHDR for PNG, SOF for JPEG. Above 4096 px per side or 16.7 Mpx gives **413**; below 256 px gives **422** (too small to carry the watermark). A 20 000 x 20 000 PNG bomb is a file of about 50 KB; it is refused here, before any pixel buffer is allocated (the test requires < 2 s and no `OutOfMemoryError`).
4. **Structural walk**:
   - PNG: chunk CRCs, IHDR first, IDAT chunks contiguous, IEND last.
   - JPEG: segment lengths; only 8-bit baseline/extended/progressive Huffman with 1 or 3 components; at most 100 scans (thousands of tiny progressive scans are a CPU bomb).
   - **Any byte after IEND/EOI is refused (415)**: that is how PNG+ZIP or JPEG+PHP polyglots are built.
   - Unknown *critical* PNG chunk: 415.
5. **Metadata never reaches the decoder**: the walk rebuilds the file with only IHDR, PLTE, tRNS, IDAT and IEND (PNG). For JPEG, it drops APP1..APP13, APP15 and COM, which carry EXIF, XMP, IPTC, ICC profiles and comments.
6. **Decoding with the JDK decoders only** (the reader class must be in `com.sun.imageio.plugins.*`, so no third-party ImageIO plugin can be picked). Decoding uses `ImageIO.setUseCache(false)` and a memory stream, ignores metadata, and treats any decoder warning ("premature end of data") as 422.
7. **Re-encoding by the server** (PNG lossless, JPEG quality 0.95), then the SHA-256 of the re-encoded bytes.

Rejection messages are constants that are safe to log and never echo the input. The exceptions carry no stack trace (an expected outcome must not be costly to throw). B maps `status()` to a generic RFC 9457 problem and must never copy the message into the response.

## 2. C-S1.2 – Bulkhead

`ImageBulkhead.call(tenant, job)` runs a job in a bounded pool:

- a **global semaphore** bounds the jobs in flight (running + queued), whatever the executor; the bound still holds with virtual threads;
- a **per-organisation semaphore** stops one tenant from filling the pool (threat TS-35);
- **admission never waits**: with no free permit the caller gets `OverloadedException` (503) at once, so request threads are never parked and `/health` stays responsive;
- **timeout**: the caller waits at most N seconds, then the job is cancelled (interrupted);
- permits are released **exactly once**, including when a job was queued and then cancelled before it started (a subtle leak, covered by a test).

`ImageWorkers` (CDI) builds two bulkheads: `interactive()` (8 in flight, 2 per organisation, 10 s) and `copies()` (4 in flight, 1 per organisation, 60 s). Each one uses a WildFly managed executor. **A creates them** (attribute names to be checked against the WildFly 42 documentation before running):

```
/subsystem=ee/managed-executor-service=imageExecutor:add(jndi-name=java:jboss/ee/concurrency/executor/imageExecutor, core-threads=4, max-threads=4, queue-length=32)
/subsystem=ee/managed-executor-service=copyExecutor:add(jndi-name=java:jboss/ee/concurrency/executor/copyExecutor, core-threads=2, max-threads=2, queue-length=8)
```

Until they exist, `ImageWorkers` logs a warning and falls back to `java:comp/DefaultManagedExecutorService`. The semaphores still enforce the limits, so the deployment does not break.

## 3. C-S1.3 – Quality

- **PSNR** = 10 log10(255² / MSE), with the MSE over R, G and B.
- **SSIM** (Wang et al. 2004) on the BT.601 luminance, 8x8 windows with a stride of 4, C1 = (0.01·255)², C2 = (0.03·255)².

Targets: PSNR ≥ 40 dB (specification: 42 dB) and SSIM ≥ 0.98.

## 4. C-S2.1 – Robust watermark (DCT 8x8 + QIM + BCH)

`QimDctWatermarkEngine` implements the frozen `WatermarkEngine` interface.

**Message.** 64 bits = 48-bit work id + CRC-16/CCITT of those 48 bits (`WatermarkPayload.of(workId)`). `embed` refuses any payload whose CRC is wrong. The message is encoded with **BCH(127,64)**, which corrects up to **t = 10** wrong bits. The generator polynomial (degree 63) is computed from the minimal polynomials in GF(2^7), not copied from a table. Decoding uses syndromes, Berlekamp–Massey and Chien search; with more than 10 errors the decoder fails instead of guessing.

**One bit in one 8x8 block (QIM).**
1. Y = 0.299 R + 0.587 G + 0.114 B.
2. One DCT coefficient c is quantised: bit 0 on the lattice Δ·k, bit 1 on Δ·k + Δ/2.
3. Extraction picks the nearest lattice, without the original image: the extraction is **blind**.
4. Because the DCT is orthonormal, changing c by d changes pixel (r, c) by d·C[u][r]·C[v][c]. Only that coefficient is touched, with no full forward/inverse transform.
5. ΔY is added equally to R, G and B, so the chrominance is unchanged.

**Two layers carry the same codeword.** This is a deviation from the roadmap, explained in section 11.

| Layer | Coefficient | Grid | Δ | Survives |
|---|---|---|---|---|
| native | (2,3) | 8x8 blocks of the image, 12x12-block tiles | 24 | JPEG, noise, median, **cropping** |
| canonical | (3,2) | 8x8 blocks of the image resampled to a 256-px short side, 16x16-block tiles | 12 | **resizing** (any uniform scale), JPEG, noise, median |

- **Keys.** Inside a tile, the cell-to-bit assignment is a Fisher–Yates permutation, and every cell gets a keyed bit flip. Both come from HMAC-SHA256 streams of the organisation key K_wm (`KeyService.derive("watermark", organisationId)`). `java.util.Random` is never used.
- **Blind search (native layer).** The extractor tries the 64 pixel offsets and keeps the 3 where the coefficients sit closest to the Δ/2 lattice. For each of those, it tries the 144 tile offsets, and each candidate is checked by BCH + CRC. This is what makes cropping harmless.
- **Weighted vote.** Each code bit is the sign of the sum of soft decisions (in [-1, 1]) over all its blocks.
- **Fail-closed.** If BCH fails or the CRC is wrong, `extract` returns `Optional.empty()` ("undetermined"), never a random id. `embed` re-reads its own output and throws `WatermarkException` (422) if the payload is unreadable, so no certificate is ever issued for an unmarked image.
- **Warm-up.** `KochZhaoWatermark` (course algorithm: order of |C(4,1)| and |C(3,2)|, the two coefficients with JPEG step 22) is kept as a tested reference only.

**Measured on the full bench** (30 images × 10 keys, `java BenchRunner`, JDK 25.0.5):

| Metric | Result | Target |
|---|---|---|
| PSNR | mean 47.2 dB, min 45.9 dB | ≥ 40 dB |
| SSIM | mean 0.985, min 0.975 | ≥ 0.98 |
| JPEG 75 / JPEG 70 | 100 % / 100 % | ≥ 95 % |
| resize 50 % / 75 % / 200 % | 100 % / 100 % / 100 % | ≥ 95 % |
| crop 20 % (random position) | 100 % | ≥ 95 % |
| Gaussian noise σ = 2 | 100 % | ≥ 95 % |
| median 3x3 | 100 % | ≥ 90 % |
| false positives (unmarked images) | 0 / 300 | ≤ 1 % |
| latency, 512–768 px images | embed 50 ms mean, extract 9 ms mean | – |

These images are synthetic (section 7). Run the bench on real photos (`--dir`) before the defense and report those numbers too.

**Limits.** Rotations above about 1°, aspect-ratio changes, print-and-scan and double attacks (for example resize 50 % *then* JPEG 60) are out of scope. With the theoretical BCH and CRC rates, a random image passes one decoding attempt with probability about 2⁻¹⁵·⁴ × 2⁻¹⁶ ≈ 3.5 × 10⁻¹⁰. At most 433 attempts are made, so the false-positive probability stays below 2 × 10⁻⁷.

## 5. C-S2.2 – Signature and ownership certificate

- **`Ed25519SigningService`** (implements the frozen `SigningService`):
  - **Key from the vault.** The private key comes from `KeyService.secret("ed25519-key")`, a **32-byte RFC 8032 seed**, which A must store under that alias in the Elytron credential store. The seed array is wiped right after use.
  - **Rebuilding the key pair.** The JDK has no API to derive the public key from a private one, so the generator is fed the seed as its only random input. The RFC 8032 test vectors 1 and 2 prove the result.
  - **`kid`** = `ed25519-` + base64url of the first 12 bytes of SHA-256(raw public key).
  - **Rotation** (SEC-CRYP-06). `trust(retiredPublicKey)` keeps old certificates verifiable; only the current key signs, and an unknown `kid` is always refused.
- **`Jcs`**: RFC 8785 canonical JSON.
  - Members are sorted by UTF-16 code units, with no whitespace and minimal string escaping.
  - Numbers follow ECMAScript (shortest round-trip, with a fix for the JDK's two-digit case such as `4.9E-324` → `5e-324`).
  - Parsing is strict: duplicate names, lone surrogates, NaN and nesting deeper than 64 are refused.
  - Tested on the RFC examples (sections 3.2.2 and 3.2.3) and 19 number vectors cross-checked with Python.
- **`CertificateService.issue(visualId, sha256, organisationId)`** gives `{"certificate":{"kid","organisationId","sha256","timestamp","visualId"},"signature":"<base64url>"}`. The timestamp is UTC to the second, from the server clock (NTP). `verify` refuses any modified field, a bad base64 signature or an unknown key.
- **Offline verification (SEC-NREP-01)**: a single file, JDK only, no TraceIT code, no network:

  ```
  java tools/verify-certificate/VerifyCertificate.java certificate.json public-key.pem
  # VALID (exit 0) or INVALID: <reason> (exit 1)
  ```
  `publicKeyPem()` exports the key. The tool deliberately re-implements its small JSON reader and JCS escaping: a verifier that shares the signer's code would share its bugs. `CertificateServiceTest` runs it as a separate process (genuine: VALID; forged organisation: INVALID; wrong key: INVALID).

## 6. C-S3.2 – Fragile seal (fail-closed)

`FragileSeal.seal(image, K_st)` writes a 256-bit tag into the LSBs of 256 colour samples chosen by the key (keyed Feistel permutation over all R/G/B samples). The tag is **HMAC-SHA256(K_st, width ‖ height ‖ every pixel byte, with the 256 carrier LSBs set to 0)**:

- changing **any bit of any pixel** (including a non-carrier LSB or the alpha channel) breaks the seal;
- without the key nobody can recompute the tag or find the carriers;
- only 256 LSBs change (PSNR > 60 dB), so the robust watermark survives.

**Order: robust watermark first, then the seal.** The robust embedding would destroy a seal applied before it, while the seal changes too little to hurt the watermark (tested). The sealed image **must be stored as PNG**, since JPEG destroys the LSBs. `verify` returns `true` only for an intact seal: any doubt or exception gives `false`.

## 7. C-S3.1 – Bench

```
mvn -B -pl traceit-bench -am package -DskipTests
java -cp traceit-bench/target/classes:traceit-hiding/target/classes \
     tn.supcom.traceit.bench.BenchRunner --images 30 --keys 10 --out traceit-bench/target/bench [--dir photos/] [--strict]
```

(On Windows, use `;` instead of `:` in the class path.)

- It writes `report.json` and `report.csv`: PSNR and SSIM (mean and min), recovery rate for each of the 9 attacks, false positives on unmarked images, and embed/extract latency (mean and p95).
- `--strict` exits with status 1 when a target is missed.
- The images are generated from a seed (`SyntheticImages`: multi-octave noise, gradients, shapes and hard edges, 4 sizes), so nothing heavy is committed. `--dir` runs the same campaign on a folder of royalty-free photos, which must not be committed.
- `.github/workflows/bench.yml` runs every Monday (and on demand), fails on a missed target and uploads the reports. A small campaign (4 × 2) also runs in `mvn verify`.

## 8. C-S3.3 – Tardos (preparation) and LSB matching

**Tardos reference simulation** (`traceit-bench/tardos/tardos_sim.py`, numpy, about 3 s):

- code length m = 1024, c0 = 3, n = 100;
- arcsine biases truncated at t = 1/(300·c0), with the symmetric (Škorić) score;
- Z is calibrated on 100 000 innocent scores, then checked on a separate hold-out set;
- detection is measured under 5 collusion strategies (majority, minority, interleaving, all-ones, all-zeros), all under the marking assumption.

| Threshold | Z | Innocent above Z (hold-out) | Colluder caught | Campaigns with an innocent accused |
|---|---|---|---|---|
| per user, ε1 = 10⁻³ (roadmap) | 95.2 | ≈ 0.1 % | 100 % | **≈ 9 %** |
| per campaign, ε1/n per user | 150.1 | 0 | 100 % | 0 / 5000 |

**Lesson.** ε1 = 10⁻³ *per user* still accuses an innocent in about 9 % of campaigns of 100 users (1 − 0.999⁹⁷). The Java implementation should use the campaign threshold. It costs nothing here, because colluders score far above both thresholds.

**LSB matching** (`LsbMatchingStego`):

- ±1 embedding on R/G/B: when the LSB differs, the sample moves up or down at random. Plain LSB replacement creates the "pairs of values" that the chi-square attack detects; matching does not.
- Rate ≤ 0.10 bit per pixel; positions come from a keyed permutation.
- The message is **AES-256-GCM encrypted before insertion** (random IV, AAD = domain + image size).
- A wrong key, a JPEG re-encoding or a clean image gives `Optional.empty()`.

## 9. Integration guide

**For B: the vertical flow, steps 3, 4, 5, 8 and 9.**

```java
@Inject ImageSanitizer sanitizer;  @Inject ImageWorkers workers;
@Inject WatermarkEngine watermark; @Inject CertificateService certificates;
@Inject FragileSeal seal;          @Inject KeyService keys;

// POST /visuals (orgId from the SESSION, never from the request)
CleanImage clean = workers.interactive().call(orgId.toString(), () -> sanitizer.sanitize(bytes, fileName));
byte[] kwm = keys.derive("watermark", orgIdBytes);
try {
    BufferedImage marked = workers.interactive().call(orgId.toString(),
            () -> watermark.embed(clean.image(), WatermarkPayload.of(workId48), kwm));
    // optional: marked = seal.seal(marked, keys.derive("seal", visualIdBytes)); then store as PNG
    byte[] stored = ImageSanitizer.encode(marked, ImageFormat.PNG);
    SignedCertificate cert = certificates.issue(visualId, sha256Hex(stored), orgId);
    // CryptoService.encrypt(stored, visualId) -> volume, DB row, AuditService.record, 201
} finally { java.util.Arrays.fill(kwm, (byte) 0); }

// POST /verify: binary answer, never a score (SEC-MARK-05)
boolean recognised = watermark.extract(sanitizedImage, kwm).isPresent();
```

Exceptions to map to RFC 9457:

| Exception | Status |
|---|---|
| `ImageRejectedException` | `status()`: 413, 415 or 422 |
| `OverloadedException` | 503 + `Retry-After` |
| `WatermarkException` | 422 |

**For A:**

- **Credential store.** Store the alias `ed25519-key` as a **32-byte random seed** (for example `openssl rand 32`). `DevKeyService` already returns 32 random bytes, but it lives in memory: the signing key, and therefore the `kid`, changes at every restart until A-S1.4 replaces it, and certificates from a previous run cannot be verified.
- **Executors.** Create the two managed executors with the CLI of section 2.
- **Required checks.** `bench.yml` is not a required check; `ci.yml` was not modified.

## 10. Security requirements covered

| Requirement | Evidence |
|---|---|
| SEC-FICH-01 (allowed types, magic bytes = extension = decoder) | `ImageSanitizer`, `ImageSanitizerTest` |
| SEC-CONF-05 / TS-27 (metadata removed) | metadata segments dropped before decoding + re-encoding; EXIF test |
| SEC-RESI-01/05, TS-32, TS-35 (bounded resources) | bomb refused in < 2 s, `ImageBulkhead`, burst test of 50 requests |
| SEC-MARK-01 (robust, blind, keyed watermark) | `QimDctWatermarkEngine`, bench |
| SEC-MARK-05 (binary answer, no score) | `extract` returns an `Optional`, no confidence value |
| SEC-NREP-01 (verifiable offline) | `tools/verify-certificate`, subprocess test |
| SEC-CRYP-06 (rotation) | `kid` + `trust(retiredKey)` |
| SEC-CRYP-07 (secrets wiped) | seed wiped after use (tested), sub-keys wiped |
| SEC-FING-01 (preparation) | Tardos simulation |
| SEC-STEG | `LsbMatchingStego` |

## 11. Deviations from the roadmap (and why)

1. **Two watermark layers instead of one.** An 8x8 grid in pixels cannot survive a resize without knowing the original size, and blind verification does not know it. The canonical layer (resampled to a fixed short side) handles resizing; the native layer with offset search handles cropping. Neither layer alone meets every target.
2. **Δ = 12 for the canonical layer** (24 for the native layer, as in the roadmap). With 24 on both layers SSIM was 0.978. The canonical layer is read on an averaged grid, where noise is already attenuated, so half the step keeps 100 % recovery and brings SSIM to 0.985.
3. **Keyed bit flips (dither in {0, Δ/2}) instead of an arbitrary dither.** The lattice stays on multiples of Δ/2 = 12, the JPEG-75 step of coefficient (2,3), so JPEG 75 leaves the native layer untouched when the grids are aligned.
4. **Repetition.** The roadmap asks for ≥ 12 blocks per bit. For a 512x512 image the native layer has 4096 blocks / 127 ≈ 32 per bit; at the 256x256 minimum it is 8 per bit. BCH(127,64) then corrects the remaining errors.
5. **Unwanted PNG ancillary chunks are dropped, not refused.** Most real photos carry `pHYs`, `iCCP` or `tEXt`, and refusing them would refuse most uploads. They never reach the decoder and the image is re-encoded anyway. Unknown critical chunks and trailing data are still refused.
6. **Fragile seal.** It uses HMAC-SHA256 instead of plain SHA-256 (anyone could recompute a plain hash), and it masks only the 256 carrier LSBs instead of zeroing all LSBs (less distortion, still detects any change).
7. **Tardos threshold.** Both thresholds are reported, and the per-campaign one is recommended (section 8).

## 12. Concepts to be able to explain

- **Why read the dimensions before decoding?** Decoding allocates width × height × 4 bytes before reading a single pixel. A 20 000² PNG of zeros is 50 KB on disk but 1.6 GB in memory. The header gives the size for free.
- **What is a bulkhead?** A ship's watertight compartment: one flooded part does not sink the ship. Here image work gets its own bounded pool and quotas per organisation. A flood of uploads gets 503s, while authentication, `/health` and other organisations keep working.
- **Robust (QIM) vs fragile (LSB), and why robust first?** The robust mark must survive changes (it answers "whose image is this?"). The fragile seal must break at the slightest change (it answers "is this the exact file we issued?"). The robust embedding rewrites many pixels and would break a seal made before it; the seal touches 256 LSBs and does not disturb the robust mark.
- **What does PSNR measure?** The pixel error energy on a log scale. 40 dB means an RMS error of about 2.5 grey levels, invisible. SSIM complements it by measuring structure (contrast, correlation) as the eye perceives it.
- **Fail-closed.** When in doubt, refuse. An unreadable watermark is "undetermined", never a guessed id; a seal check that throws is "broken"; an image that cannot carry the mark gets no certificate.
- **Why Δ = 24?** It sets the robustness/invisibility trade-off. The largest coefficient change is Δ/2 = 12, so pixels change by at most 3 grey levels. The decision margin is Δ/4 = 6. And Δ/2 equals the JPEG-75 quantisation step of coefficient (2,3), so aligned JPEG 75 maps our lattice points onto themselves.
- **Why a check code in the message?** BCH corrects errors but can "correct" random noise into a wrong valid codeword (probability about 2⁻¹⁵). The CRC-16 makes that event 65 536 times rarer, so a non-marked image gives "undetermined" instead of accusing someone.
- **Why JCS?** `{"a":1,"b":2}` and `{ "b":2, "a":1 }` are the same data but different bytes, so a signature over raw JSON would break on re-serialisation. Canonicalisation fixes one byte string per value.
- **Why Ed25519?** It is deterministic (no per-signature nonce to leak, unlike ECDSA's Sony PS3 failure), fast, has 64-byte signatures and leaves no parameter to choose: no `alg` field and no curve negotiation.
- **Why HMAC streams and not `java.util.Random` for the permutation?** `Random` is a 48-bit linear generator: from a few outputs one recovers the seed and then the whole permutation. HMAC-SHA256 is a PRF, so without K_wm the positions stay unpredictable.
