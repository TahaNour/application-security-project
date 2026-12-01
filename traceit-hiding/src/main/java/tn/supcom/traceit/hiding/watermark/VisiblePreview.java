package tn.supcom.traceit.hiding.watermark;

import jakarta.enterprise.context.ApplicationScoped;

import java.awt.AlphaComposite;
import java.awt.Color;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.util.Objects;

/**
 * Visible watermark of the previews (W-02, SEC-MARK-06): the preview is reduced to at
 * most {@value #MAX_SIDE} px and covered by a mosaic of text (organisation and recipient)
 * at 45 degrees, opacity {@value #OPACITY}. The mosaic covers the whole image, so it is
 * still present after cropping; a preview is a deterrent, never a usable copy.
 */
@ApplicationScoped
public class VisiblePreview {

    public static final int MAX_SIDE = 1024;
    public static final float OPACITY = 0.35f;
    static final int MAX_LABEL = 120;

    /**
     * @param label text of the mosaic, for example "Studio Nawras - D4"; control characters
     *              are removed and it is cut at 120 characters
     */
    public BufferedImage render(BufferedImage source, String label) {
        Objects.requireNonNull(source, "source");
        String text = clean(label);
        int w = source.getWidth();
        int h = source.getHeight();
        double scale = Math.min(1.0, (double) MAX_SIDE / Math.max(w, h));
        int pw = Math.max(1, (int) Math.round(w * scale));
        int ph = Math.max(1, (int) Math.round(h * scale));
        BufferedImage preview = scale < 1 ? Registration.resample(source, pw, ph) : copy(source);

        Graphics2D g = preview.createGraphics();
        try {
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g.setComposite(AlphaComposite.getInstance(AlphaComposite.SRC_OVER, OPACITY));
            g.setFont(new Font(Font.SANS_SERIF, Font.BOLD, Math.max(14, Math.max(pw, ph) / 28)));
            FontMetrics metrics = g.getFontMetrics();
            int stepX = metrics.stringWidth(text) + metrics.getHeight() * 2;
            int stepY = metrics.getHeight() * 3;
            int diagonal = (int) Math.ceil(Math.hypot(pw, ph));
            g.rotate(-Math.PI / 4, pw / 2.0, ph / 2.0);
            for (int y = -diagonal; y < diagonal * 2; y += stepY) {
                int shift = ((y / stepY) % 2) * stepX / 2; // staggered rows
                for (int x = -diagonal - shift; x < diagonal * 2; x += stepX) {
                    g.setColor(Color.BLACK);
                    g.drawString(text, x + 1, y + 1);
                    g.setColor(Color.WHITE);
                    g.drawString(text, x, y);
                }
            }
        } finally {
            g.dispose();
        }
        return preview;
    }

    static String clean(String label) {
        String text = label == null ? "" : label.replaceAll("\\p{Cntrl}|[\\u2028\\u2029]", " ").strip();
        if (text.isEmpty()) {
            text = "TraceIT";
        }
        return text.length() > MAX_LABEL ? text.substring(0, MAX_LABEL) : text;
    }

    private static BufferedImage copy(BufferedImage src) {
        BufferedImage out = new BufferedImage(src.getWidth(), src.getHeight(), BufferedImage.TYPE_INT_RGB);
        Graphics2D g = out.createGraphics();
        g.drawImage(src, 0, 0, null);
        g.dispose();
        return out;
    }
}
