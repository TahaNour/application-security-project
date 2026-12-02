package tn.supcom.traceit.bench;

import tn.supcom.traceit.hiding.quality.ImageQuality;
import tn.supcom.traceit.hiding.watermark.PerceptualHash;
import tn.supcom.traceit.hiding.watermark.QimDctWatermarkEngine;
import tn.supcom.traceit.hiding.watermark.Registration;
import tn.supcom.traceit.hiding.watermark.WatermarkPayload;

import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicIntegerArray;
import java.util.stream.IntStream;

/**
 * Watermark bench (C-S3.1): N images x K keys x every {@link Attack}.
 *
 * <pre>
 *   java -cp traceit-bench/target/classes:traceit-hiding/target/classes \
 *        tn.supcom.traceit.bench.BenchRunner [--images 30] [--keys 10] [--out target/bench]
 *        [--dir photos/] [--strict]
 * </pre>
 * Without {@code --dir} the images are generated ({@link SyntheticImages}); with it, the
 * PNG/JPEG files of that folder are used (royalty-free photos, never committed).
 * Writes {@code report.json} and {@code report.csv}: mean/min PSNR and SSIM, recovery
 * rate per attack, false-positive rate on unmarked images, embed/extract latency.
 * With {@code --strict} the exit code is 1 when a target is missed (for CI).
 */
public final class BenchRunner {

    static final double PSNR_TARGET = 40.0;
    static final double SSIM_TARGET = 0.98;
    static final double FALSE_POSITIVE_TARGET = 0.01;

    /** Result of one campaign. */
    public record Report(int images, int keys, double psnrMean, double psnrMin, double ssimMean, double ssimMin,
                         Map<Attack, int[]> recovery, Map<Attack, int[]> phashMatch, int falsePositives, int unmarkedTrials,
                         double embedMillisMean, double embedMillisP95, double extractMillisMean,
                         double extractMillisP95) {

        public double rate(Attack attack) {
            int[] r = recovery.get(attack);
            return (double) r[0] / r[1];
        }

        /** Share of attacked images whose original is found by pHash (distance <= 12). */
        public double phashRate(Attack attack) {
            int[] r = phashMatch.get(attack);
            return (double) r[0] / r[1];
        }

        public double falsePositiveRate() {
            return (double) falsePositives / unmarkedTrials;
        }

        public boolean meetsTargets() {
            boolean ok = psnrMin >= PSNR_TARGET && ssimMean >= SSIM_TARGET
                    && falsePositiveRate() <= FALSE_POSITIVE_TARGET;
            for (Attack a : Attack.values()) {
                ok &= rate(a) >= a.target();
            }
            return ok;
        }
    }

    private BenchRunner() { }

    public static void main(String[] args) throws IOException {
        int images = 30;
        int keys = 10;
        Path out = Path.of("target", "bench");
        boolean strict = false;
        Path dir = null;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--images" -> images = Integer.parseInt(args[++i]);
                case "--keys" -> keys = Integer.parseInt(args[++i]);
                case "--out" -> out = Path.of(args[++i]);
                case "--dir" -> dir = Path.of(args[++i]);
                case "--strict" -> strict = true;
                default -> {
                    System.err.println("usage: BenchRunner [--images N] [--keys K] [--out DIR] [--dir PHOTOS] [--strict]");
                    System.exit(2);
                }
            }
        }
        Report report = dir == null ? run(images, keys) : run(loadFolder(dir, images), keys);
        write(report, out);
        System.out.println(summary(report));
        System.out.println("report written to " + out.toAbsolutePath());
        if (strict && !report.meetsTargets()) {
            System.exit(1);
        }
    }

    public static Report run(int imageCount, int keyCount) {
        List<java.util.function.Supplier<BufferedImage>> sources = new ArrayList<>();
        for (int i = 0; i < imageCount; i++) {
            long seed = i;
            sources.add(() -> SyntheticImages.generate(seed));
        }
        return run(sources, keyCount);
    }

    /** Loads up to {@code limit} PNG/JPEG files of a folder, in name order. */
    static List<java.util.function.Supplier<BufferedImage>> loadFolder(Path dir, int limit) throws IOException {
        List<java.util.function.Supplier<BufferedImage>> sources = new ArrayList<>();
        try (var files = Files.list(dir)) {
            for (Path file : files.filter(f -> f.getFileName().toString().toLowerCase(Locale.ROOT).matches(".*\\.(png|jpe?g)"))
                    .sorted().limit(limit).toList()) {
                sources.add(() -> {
                    try {
                        BufferedImage read = javax.imageio.ImageIO.read(file.toFile());
                        BufferedImage rgb = new BufferedImage(read.getWidth(), read.getHeight(), BufferedImage.TYPE_INT_RGB);
                        rgb.createGraphics().drawImage(read, 0, 0, null);
                        return rgb;
                    } catch (IOException e) {
                        throw new java.io.UncheckedIOException(e);
                    }
                });
            }
        }
        if (sources.isEmpty()) {
            throw new IllegalArgumentException("no PNG or JPEG file in " + dir);
        }
        return sources;
    }

    static Report run(List<java.util.function.Supplier<BufferedImage>> sources, int keyCount) {
        int imageCount = sources.size();
        QimDctWatermarkEngine engine = new QimDctWatermarkEngine();
        Attack[] attacks = Attack.values();
        AtomicIntegerArray recovered = new AtomicIntegerArray(attacks.length);
        AtomicIntegerArray phashFound = new AtomicIntegerArray(attacks.length);
        AtomicInteger falsePositives = new AtomicInteger();
        int trials = imageCount * keyCount;
        double[] psnr = new double[trials];
        double[] ssim = new double[trials];
        double[] embedMillis = new double[trials];
        List<Double> extractMillis = java.util.Collections.synchronizedList(new ArrayList<>());

        IntStream.range(0, imageCount).parallel().forEach(i -> {
            BufferedImage original = sources.get(i).get();
            int width = original.getWidth();
            int height = original.getHeight();
            long originalHash = PerceptualHash.of(original);
            for (int k = 0; k < keyCount; k++) {
                int t = i * keyCount + k;
                byte[] key = key(k);
                byte[] payload = WatermarkPayload.of(((long) i << 16) | k);

                long start = System.nanoTime();
                BufferedImage marked = engine.embed(original, payload, key);
                embedMillis[t] = (System.nanoTime() - start) / 1e6;
                psnr[t] = ImageQuality.psnr(original, marked);
                ssim[t] = ImageQuality.ssim(original, marked);

                for (int a = 0; a < attacks.length; a++) {
                    BufferedImage attacked = attacks[a].apply(marked, 31L * t + a);
                    if (PerceptualHash.matches(originalHash, PerceptualHash.of(attacked))) {
                        phashFound.incrementAndGet(a); // flux D step 2: the original is a candidate
                    }
                    long s = System.nanoTime();
                    // flux D step 3-4: registration on the original's size, then reading
                    Optional<byte[]> read = Registration.extract(engine, attacked, marked, key);
                    extractMillis.add((System.nanoTime() - s) / 1e6);
                    if (read.isPresent() && Arrays.equals(read.get(), payload)) {
                        recovered.incrementAndGet(a);
                    }
                }
                // The unmarked image must stay "undetermined", even read with its marked
                // version as reference (worst case of flux D).
                if (Registration.extract(engine, original, marked, key).isPresent()) {
                    falsePositives.incrementAndGet();
                }
            }
        });

        Map<Attack, int[]> recovery = new EnumMap<>(Attack.class);
        Map<Attack, int[]> phash = new EnumMap<>(Attack.class);
        for (int a = 0; a < attacks.length; a++) {
            recovery.put(attacks[a], new int[] {recovered.get(a), trials});
            phash.put(attacks[a], new int[] {phashFound.get(a), trials});
        }
        double[] extract = extractMillis.stream().mapToDouble(Double::doubleValue).toArray();
        return new Report(imageCount, keyCount, mean(psnr), Arrays.stream(psnr).min().orElse(0),
                mean(ssim), Arrays.stream(ssim).min().orElse(0), recovery, phash, falsePositives.get(), trials,
                mean(embedMillis), percentile(embedMillis, 0.95), mean(extract), percentile(extract, 0.95));
    }

    /** Bench keys: fixed and public on purpose (reproducible); never used outside the bench. */
    static byte[] key(int k) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(("traceit-bench-key-" + k).getBytes(StandardCharsets.US_ASCII));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static void write(Report r, Path dir) throws IOException {
        Files.createDirectories(dir);
        StringBuilder csv = new StringBuilder("metric,value,target,pass\n");
        csv.append(String.format(Locale.ROOT, "psnr_mean_db,%.2f,,%n", r.psnrMean()));
        csv.append(String.format(Locale.ROOT, "psnr_min_db,%.2f,%.1f,%s%n", r.psnrMin(), PSNR_TARGET, r.psnrMin() >= PSNR_TARGET));
        csv.append(String.format(Locale.ROOT, "ssim_mean,%.4f,%.2f,%s%n", r.ssimMean(), SSIM_TARGET, r.ssimMean() >= SSIM_TARGET));
        csv.append(String.format(Locale.ROOT, "ssim_min,%.4f,,%n", r.ssimMin()));
        for (Attack a : Attack.values()) {
            csv.append(String.format(Locale.ROOT, "recovery_%s,%.4f,%.2f,%s%n", a.label(), r.rate(a), a.target(), r.rate(a) >= a.target()));
        }
        for (Attack a : Attack.values()) {
            csv.append(String.format(Locale.ROOT, "phash_candidate_%s,%.4f,,%n", a.label(), r.phashRate(a)));
        }
        csv.append(String.format(Locale.ROOT, "false_positive_rate,%.4f,%.2f,%s%n", r.falsePositiveRate(),
                FALSE_POSITIVE_TARGET, r.falsePositiveRate() <= FALSE_POSITIVE_TARGET));
        csv.append(String.format(Locale.ROOT, "embed_ms_mean,%.1f,,%n", r.embedMillisMean()));
        csv.append(String.format(Locale.ROOT, "embed_ms_p95,%.1f,,%n", r.embedMillisP95()));
        csv.append(String.format(Locale.ROOT, "extract_ms_mean,%.1f,,%n", r.extractMillisMean()));
        csv.append(String.format(Locale.ROOT, "extract_ms_p95,%.1f,,%n", r.extractMillisP95()));
        Files.writeString(dir.resolve("report.csv"), csv, StandardCharsets.UTF_8);

        StringBuilder json = new StringBuilder("{\n");
        json.append(String.format(Locale.ROOT, "  \"generatedAt\": \"%s\",%n", Instant.now()));
        json.append(String.format(Locale.ROOT, "  \"java\": \"%s\",%n", System.getProperty("java.version")));
        json.append(String.format(Locale.ROOT, "  \"images\": %d, \"keys\": %d, \"attacks\": %d,%n", r.images(), r.keys(), Attack.values().length));
        json.append(String.format(Locale.ROOT, "  \"psnr\": {\"mean\": %.2f, \"min\": %.2f, \"target\": %.1f},%n", r.psnrMean(), r.psnrMin(), PSNR_TARGET));
        json.append(String.format(Locale.ROOT, "  \"ssim\": {\"mean\": %.4f, \"min\": %.4f, \"target\": %.2f},%n", r.ssimMean(), r.ssimMin(), SSIM_TARGET));
        json.append("  \"recovery\": {\n");
        Attack[] attacks = Attack.values();
        for (int a = 0; a < attacks.length; a++) {
            int[] c = r.recovery().get(attacks[a]);
            json.append(String.format(Locale.ROOT, "    \"%s\": {\"recovered\": %d, \"trials\": %d, \"rate\": %.4f, \"target\": %.2f, \"phashCandidateRate\": %.4f}%s%n",
                    attacks[a].label(), c[0], c[1], r.rate(attacks[a]), attacks[a].target(), r.phashRate(attacks[a]), a < attacks.length - 1 ? "," : ""));
        }
        json.append("  },\n");
        json.append(String.format(Locale.ROOT, "  \"falsePositives\": {\"count\": %d, \"trials\": %d, \"rate\": %.4f, \"target\": %.2f},%n",
                r.falsePositives(), r.unmarkedTrials(), r.falsePositiveRate(), FALSE_POSITIVE_TARGET));
        json.append(String.format(Locale.ROOT, "  \"latencyMillis\": {\"embedMean\": %.1f, \"embedP95\": %.1f, \"extractMean\": %.1f, \"extractP95\": %.1f},%n",
                r.embedMillisMean(), r.embedMillisP95(), r.extractMillisMean(), r.extractMillisP95()));
        json.append(String.format(Locale.ROOT, "  \"meetsTargets\": %s%n}%n", r.meetsTargets()));
        Files.writeString(dir.resolve("report.json"), json, StandardCharsets.UTF_8);
    }

    static String summary(Report r) {
        StringBuilder s = new StringBuilder();
        s.append(String.format(Locale.ROOT, "TraceIT watermark bench: %d images x %d keys%n", r.images(), r.keys()));
        s.append(String.format(Locale.ROOT, "  PSNR mean %.2f dB (min %.2f, target >= %.0f)%n", r.psnrMean(), r.psnrMin(), PSNR_TARGET));
        s.append(String.format(Locale.ROOT, "  SSIM mean %.4f (min %.4f, target >= %.2f)%n", r.ssimMean(), r.ssimMin(), SSIM_TARGET));
        for (Attack a : Attack.values()) {
            s.append(String.format(Locale.ROOT, "  %-13s %6.2f %% (target >= %.0f %%)   pHash candidate %6.2f %%%n",
                    a.label(), 100 * r.rate(a), 100 * a.target(), 100 * r.phashRate(a)));
        }
        s.append(String.format(Locale.ROOT, "  false positives %d / %d (target <= %.0f %%)%n", r.falsePositives(), r.unmarkedTrials(), 100 * FALSE_POSITIVE_TARGET));
        s.append(String.format(Locale.ROOT, "  embed %.0f ms mean (p95 %.0f), extract %.0f ms mean (p95 %.0f)%n",
                r.embedMillisMean(), r.embedMillisP95(), r.extractMillisMean(), r.extractMillisP95()));
        s.append("  targets met: ").append(r.meetsTargets());
        return s.toString();
    }

    private static double mean(double[] v) {
        return Arrays.stream(v).average().orElse(0);
    }

    private static double percentile(double[] v, double p) {
        if (v.length == 0) {
            return 0;
        }
        double[] sorted = v.clone();
        Arrays.sort(sorted);
        return sorted[Math.min(sorted.length - 1, (int) Math.ceil(p * sorted.length) - 1)];
    }
}
