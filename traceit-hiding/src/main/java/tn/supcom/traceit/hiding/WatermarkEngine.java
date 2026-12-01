package tn.supcom.traceit.hiding;

import java.awt.image.BufferedImage;
import java.util.Optional;

/**
 * Robust invisible watermark (frozen contract, owner: C).
 * An empty Optional from extract means "undetermined".
 */
public interface WatermarkEngine {
    BufferedImage embed(BufferedImage img, byte[] payload8Bytes, byte[] key);
    Optional<byte[]> extract(BufferedImage img, byte[] key);
}
