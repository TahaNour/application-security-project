package tn.supcom.traceit.hiding.watermark;

import org.junit.jupiter.api.Test;
import tn.supcom.traceit.hiding.TestImages;
import tn.supcom.traceit.hiding.quality.ImageQuality;

import java.awt.image.BufferedImage;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** SEC-MARK-06: previews of at most 1 024 px with a visible mosaic. */
class VisiblePreviewTest {

    private final VisiblePreview preview = new VisiblePreview();

    @Test
    void largeVisualsAreReducedTo1024PxKeepingTheAspect() {
        BufferedImage p = preview.render(TestImages.natural(1, 2048, 1536), "Studio Nawras - D4");
        assertEquals(1024, p.getWidth());
        assertEquals(768, p.getHeight());
    }

    @Test
    void theMosaicIsVisibleEverywhere() {
        BufferedImage src = TestImages.natural(2, 600, 600);
        BufferedImage p = preview.render(src, "Studio Nawras - D4");
        assertTrue(ImageQuality.psnr(src, p) < 30, "the mark must be visible");
        // every quarter of the preview carries part of the mosaic (it survives cropping)
        for (int qx = 0; qx < 2; qx++) {
            for (int qy = 0; qy < 2; qy++) {
                BufferedImage a = src.getSubimage(qx * 300, qy * 300, 300, 300);
                BufferedImage b = p.getSubimage(qx * 300, qy * 300, 300, 300);
                assertTrue(ImageQuality.psnr(a, b) < 35, "quarter " + qx + "," + qy);
            }
        }
    }

    @Test
    void labelsAreCleanedAndBounded() {
        assertEquals("a b", VisiblePreview.clean("a\r\nb".replace("\r\n", "\n")));
        assertEquals("TraceIT", VisiblePreview.clean("\u0000\u2028"));
        assertEquals(VisiblePreview.MAX_LABEL, VisiblePreview.clean("x".repeat(500)).length());
    }
}
