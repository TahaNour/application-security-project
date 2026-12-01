package tn.supcom.traceit.bench;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Smoke run of the bench on a small campaign; the full one runs weekly in CI. */
class BenchRunnerTest {

    @Test
    void smallCampaignMeetsTheTargetsAndWritesTheReports(@TempDir Path dir) throws Exception {
        BenchRunner.Report report = BenchRunner.run(4, 2);
        BenchRunner.write(report, dir);
        System.out.println(BenchRunner.summary(report));

        assertEquals(8, report.recovery().get(Attack.NONE)[1]);
        assertTrue(report.psnrMin() >= BenchRunner.PSNR_TARGET);
        assertEquals(1.0, report.rate(Attack.NONE));
        assertEquals(1.0, report.rate(Attack.JPEG_75), "step 8 of the vertical flow");
        assertEquals(0, report.falsePositives());
        assertTrue(Files.readString(dir.resolve("report.json")).contains("\"recovery\""));
        assertTrue(Files.readString(dir.resolve("report.csv")).startsWith("metric,value,target,pass"));
    }

    @Test
    void imagesAreReproducible() {
        var a = SyntheticImages.generate(7);
        var b = SyntheticImages.generate(7);
        int w = a.getWidth();
        int h = a.getHeight();
        assertTrue(java.util.Arrays.equals(a.getRGB(0, 0, w, h, null, 0, w), b.getRGB(0, 0, w, h, null, 0, w)));
    }
}
