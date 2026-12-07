package dev.chiffonupdater.neoforge.client.ui.bg;

import com.mojang.blaze3d.platform.NativeImage;
import com.mojang.blaze3d.systems.RenderSystem;
import dev.chiffonupdater.core.ChiffonCore;
import dev.chiffonupdater.core.config.BackgroundConfig;
import dev.chiffonupdater.neoforge.client.runtime.UpdaterFileLogger;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.renderer.texture.DynamicTexture;
import net.minecraft.resources.ResourceLocation;
import org.lwjgl.glfw.GLFW;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Arknights-style multi-image Minecraft {@link GuiGraphics} slideshow background renderer (v0.2.1):
 * <ul>
 *   <li>Strictly driven by {@code System.nanoTime()} via {@link SlideshowMotionController} (decoupled from 20 TPS)</li>
 *   <li>Dual-slot GPU texture reuse ({@code bg_slide_0}, {@code bg_slide_1}) + {@link GuiGraphics#enableScissor}
 *       viewport clipping; unused slot is released immediately at rest so VRAM holds at most 1 idle texture</li>
 *   <li>{@code easeOutExpo} displacement + alpha choreography + {@code 1.06x} cover overscan inner UV parallax</li>
 *   <li>Infinite same-direction wrap, keyboard arrows, mouse drag with 15% / Flick commit &amp; elastic snap-back,
 *       and seamless mid-animation interruption</li>
 * </ul>
 */
public final class SlideshowBackgroundRenderer implements BackgroundRenderer {
    public static final long MAX_SLIDE_BYTES = 4L * 1024 * 1024;
    public static final long MAX_LEGACY_SINGLE_BYTES = 8L * 1024 * 1024;
    public static final int MAX_DIMENSION = 4096;

    private static final List<String> LEGACY_SINGLE_CANDIDATES = List.of(
            "background.png",
            "background.jpg",
            "background.jpeg",
            "background.webp"
    );

    private static final ResourceLocation SLOT_0_ID =
            ResourceLocation.fromNamespaceAndPath(ChiffonCore.MOD_ID, "dynamic/bg_slide_0");
    private static final ResourceLocation SLOT_1_ID =
            ResourceLocation.fromNamespaceAndPath(ChiffonCore.MOD_ID, "dynamic/bg_slide_1");

    private static final class TextureSlot {
        final ResourceLocation id;
        DynamicTexture texture;
        int width = 1;
        int height = 1;
        int slideIndex = -1;

        TextureSlot(ResourceLocation id) {
            this.id = id;
        }

        boolean isLoaded() {
            return texture != null;
        }

        void upload(NativeImage image, int slideIndex) {
            release();
            this.width = Math.max(1, image.getWidth());
            this.height = Math.max(1, image.getHeight());
            this.slideIndex = slideIndex;
            this.texture = new DynamicTexture(image);
            Minecraft.getInstance().getTextureManager().register(id, this.texture);
        }

        void release() {
            if (texture != null) {
                Minecraft mc = Minecraft.getInstance();
                if (mc != null && mc.getTextureManager() != null) {
                    mc.getTextureManager().release(id);
                }
                texture.close();
                texture = null;
            }
            this.slideIndex = -1;
        }
    }

    private final Path backgroundDir;
    private final List<Path> configuredSlides;
    private final UpdaterFileLogger logger;
    private final SlideshowMotionController motion;

    private final TextureSlot[] slots = {new TextureSlot(SLOT_0_ID), new TextureSlot(SLOT_1_ID)};
    private final List<Path> validSlides = new ArrayList<>();

    private boolean initialized;
    private boolean usingSlideshowList;
    private SlideshowMotionController.RenderFrame lastFrame;

    public SlideshowBackgroundRenderer(
            Path instanceRoot,
            BackgroundConfig.FallbackSlideshowConfig config,
            UpdaterFileLogger logger
    ) {
        this.backgroundDir = instanceRoot.toAbsolutePath().normalize()
                .resolve("config")
                .resolve("chiffon-updater");
        this.logger = logger;

        List<Path> resolved = new ArrayList<>();
        long intervalMs;
        long fadeMs;
        if (config != null && !config.images().isEmpty()) {
            for (String rel : config.images()) {
                Path p = backgroundDir.resolve(rel).normalize();
                if (p.startsWith(backgroundDir)) {
                    resolved.add(p);
                }
            }
            intervalMs = config.intervalSeconds() * 1000L;
            fadeMs = config.fadeMs();
        } else {
            intervalMs = BackgroundConfig.FallbackSlideshowConfig.DEFAULT_INTERVAL_SECONDS * 1000L;
            fadeMs = 520L;
        }
        this.configuredSlides = List.copyOf(resolved);
        this.motion = new SlideshowMotionController(0, intervalMs, fadeMs);
    }

    @Override
    public boolean supportsInteractiveSlideshow() {
        return initialized && usingSlideshowList && validSlides.size() > 1;
    }

    @Override
    public SlideshowHudSnapshot slideshowHudSnapshot() {
        if (!supportsInteractiveSlideshow() || lastFrame == null) {
            return SlideshowHudSnapshot.EMPTY;
        }
        return new SlideshowHudSnapshot(
                true,
                validSlides.size(),
                lastFrame.activeIndicatorIndex(),
                lastFrame.outgoingIndicatorIndex(),
                lastFrame.indicatorProgress()
        );
    }

    @Override
    public void nextSlide() {
        if (supportsInteractiveSlideshow()) {
            motion.triggerNext(System.nanoTime());
        }
    }

    @Override
    public void prevSlide() {
        if (supportsInteractiveSlideshow()) {
            motion.triggerPrev(System.nanoTime());
        }
    }

    @Override
    public void jumpToSlide(int index) {
        if (supportsInteractiveSlideshow()) {
            motion.jumpTo(index, System.nanoTime());
        }
    }

    @Override
    public boolean onSlideshowPointerDown(double mouseX, double mouseY, int button, int screenWidth, int screenHeight) {
        if (button != 0 || !supportsInteractiveSlideshow()) {
            return false;
        }
        return motion.beginDrag(mouseX, screenWidth, System.nanoTime());
    }

    @Override
    public boolean onSlideshowPointerDrag(double mouseX, double mouseY, int button, int screenWidth, int screenHeight) {
        if (button != 0 || motion.mode() != SlideshowMotionController.Mode.DRAGGING) {
            return false;
        }
        motion.updateDrag(mouseX, screenWidth, System.nanoTime());
        return true;
    }

    @Override
    public boolean onSlideshowPointerUp(double mouseX, double mouseY, int button, int screenWidth, int screenHeight) {
        if (button != 0 || motion.mode() != SlideshowMotionController.Mode.DRAGGING) {
            return false;
        }
        motion.endDrag(mouseX, screenWidth, System.nanoTime());
        return true;
    }

    @Override
    public boolean onSlideshowKeyPressed(int keyCode) {
        if (!supportsInteractiveSlideshow()) {
            return false;
        }
        if (keyCode == GLFW.GLFW_KEY_RIGHT) {
            motion.triggerNext(System.nanoTime());
            return true;
        }
        if (keyCode == GLFW.GLFW_KEY_LEFT) {
            motion.triggerPrev(System.nanoTime());
            return true;
        }
        return false;
    }

    @Override
    public void render(GuiGraphics graphics, int screenWidth, int screenHeight, float partialTick) {
        if (screenWidth <= 0 || screenHeight <= 0) {
            return;
        }
        long nowNanos = System.nanoTime();
        ensureInitialized(nowNanos);

        graphics.enableScissor(0, 0, screenWidth, screenHeight);
        try {
            // Solid dark base underneath transparent transitions so no cleared framebuffer peeks through
            graphics.fill(0, 0, screenWidth, screenHeight, 0xFF0E121A);

            if (!usingSlideshowList || validSlides.size() <= 1) {
                TextureSlot active = slots[0].isLoaded() ? slots[0] : slots[1];
                drawSlotParallaxCover(graphics, active, screenWidth, screenHeight, 0.0, 1.0, 0.0);
                return;
            }

            SlideshowMotionController.RenderFrame frame = motion.sample(nowNanos);
            this.lastFrame = frame;

            TextureSlot secondarySlot = null;
            if (frame.hasSecondary()) {
                secondarySlot = ensureSlotForSlide(frame.secondarySlideIndex(), frame.primarySlideIndex());
            }
            TextureSlot primarySlot = ensureSlotForSlide(frame.primarySlideIndex(), frame.secondarySlideIndex());

            // Release unused slot immediately once settled in IDLE to keep VRAM <= 1 idle texture
            if (frame.mode() == SlideshowMotionController.Mode.IDLE) {
                for (TextureSlot slot : slots) {
                    if (slot != primarySlot && slot.isLoaded()) {
                        slot.release();
                    }
                }
            }

            // Draw outgoing/background slot first, then incoming/active slot on top
            if (secondarySlot != null && frame.hasSecondary()) {
                drawSlotParallaxCover(
                        graphics,
                        secondarySlot,
                        screenWidth,
                        screenHeight,
                        frame.secondaryOffsetRatio(),
                        frame.secondaryAlpha(),
                        frame.secondaryUvParallaxRatio()
                );
            }
            if (primarySlot != null) {
                drawSlotParallaxCover(
                        graphics,
                        primarySlot,
                        screenWidth,
                        screenHeight,
                        frame.primaryOffsetRatio(),
                        frame.primaryAlpha(),
                        frame.primaryUvParallaxRatio()
                );
            }
        } finally {
            graphics.disableScissor();
        }
    }

    private TextureSlot ensureSlotForSlide(int targetSlideIdx, int protectedSlideIdx) {
        if (targetSlideIdx < 0 || targetSlideIdx >= validSlides.size()) {
            return null;
        }
        if (slots[0].isLoaded() && slots[0].slideIndex == targetSlideIdx) {
            return slots[0];
        }
        if (slots[1].isLoaded() && slots[1].slideIndex == targetSlideIdx) {
            return slots[1];
        }
        // Pick the slot that does NOT hold protectedSlideIdx
        TextureSlot victim = (slots[0].slideIndex == protectedSlideIdx) ? slots[1] : slots[0];
        NativeImage decoded = tryDecodeFile(validSlides.get(targetSlideIdx), MAX_SLIDE_BYTES);
        if (decoded != null) {
            victim.upload(decoded, targetSlideIdx);
            return victim;
        }
        return slots[0].isLoaded() ? slots[0] : (slots[1].isLoaded() ? slots[1] : null);
    }

    private void ensureInitialized(long nowNanos) {
        if (initialized) {
            return;
        }
        initialized = true;
        validSlides.clear();

        // 1. Probe configured slideshow list and retain readable candidates (decoding first image immediately)
        if (!configuredSlides.isEmpty()) {
            NativeImage firstDecoded = null;
            for (Path candidate : configuredSlides) {
                if (candidate != null && Files.isRegularFile(candidate)) {
                    try {
                        long sz = Files.size(candidate);
                        if (sz > 0L && sz <= MAX_SLIDE_BYTES) {
                            if (firstDecoded == null) {
                                NativeImage img = tryDecodeFile(candidate, MAX_SLIDE_BYTES);
                                if (img != null) {
                                    firstDecoded = img;
                                    validSlides.add(candidate);
                                }
                            } else {
                                validSlides.add(candidate);
                            }
                        }
                    } catch (IOException ignored) {
                    }
                }
            }
            if (firstDecoded != null) {
                slots[0].upload(firstDecoded, 0);
                usingSlideshowList = true;
                motion.setSlideCount(validSlides.size(), nowNanos);
                lastFrame = motion.sample(nowNanos);
                return;
            }
        }

        // 2. Downward compatibility: legacy single config/chiffon-updater/background.{png,jpg,jpeg,webp}
        if (Files.isDirectory(backgroundDir)) {
            for (String candidateName : LEGACY_SINGLE_CANDIDATES) {
                Path candidate = backgroundDir.resolve(candidateName);
                if (Files.isRegularFile(candidate)) {
                    NativeImage img = tryDecodeFile(candidate, MAX_LEGACY_SINGLE_BYTES);
                    if (img != null) {
                        slots[0].upload(img, 0);
                        usingSlideshowList = false;
                        motion.setSlideCount(1, nowNanos);
                        return;
                    }
                }
            }
        }

        // 3. Built-in dark backdrop fallback (never purple/black missing texture)
        slots[0].upload(createBuiltInDarkBackdrop(256, 144), 0);
        usingSlideshowList = false;
        motion.setSlideCount(1, nowNanos);
    }

    private NativeImage tryDecodeFile(Path path, long maxBytes) {
        if (path == null || !Files.isRegularFile(path)) {
            if (logger != null && path != null) {
                logger.warn("Slideshow image missing, skipping: " + path);
            }
            return null;
        }
        NativeImage image = null;
        try {
            long size = Files.size(path);
            if (size <= 0 || size > maxBytes) {
                if (logger != null) {
                    logger.warn("Slideshow image skipped (size=" + size + " bytes, max=" + maxBytes + "): " + path);
                }
                return null;
            }
            byte[] raw = Files.readAllBytes(path);
            image = decodeImage(raw);
            if (image == null || image.getWidth() <= 0 || image.getHeight() <= 0
                    || image.getWidth() > MAX_DIMENSION || image.getHeight() > MAX_DIMENSION) {
                if (logger != null) {
                    logger.warn("Slideshow image skipped (invalid dimensions, max " + MAX_DIMENSION + "px): " + path);
                }
                if (image != null) {
                    image.close();
                }
                return null;
            }
            return image;
        } catch (IOException | RuntimeException e) {
            if (logger != null) {
                logger.warn("Slideshow image corrupt or unreadable, skipping " + path + ": " + e.getMessage());
            }
            if (image != null) {
                image.close();
            }
            return null;
        }
    }

    /**
     * Draws a slot in aspect-ratio-preserving Cover mode zoomed by {@code 1.06x} with horizontal slide displacement
     * and clamped inverse inner UV parallax shift.
     */
    private static void drawSlotParallaxCover(
            GuiGraphics graphics,
            TextureSlot slot,
            int screenWidth,
            int screenHeight,
            double offsetRatio,
            double alpha,
            double uvParallaxRatio
    ) {
        if (slot == null || !slot.isLoaded()) {
            graphics.fill(0, 0, screenWidth, screenHeight, 0xFF101318);
            return;
        }
        double imgAspect = (double) slot.width / (double) slot.height;
        double winAspect = (double) screenWidth / (double) screenHeight;

        double baseCoverW;
        double baseCoverH;
        if (imgAspect > winAspect) {
            baseCoverH = slot.height;
            baseCoverW = slot.height * winAspect;
        } else {
            baseCoverW = slot.width;
            baseCoverH = slot.width / winAspect;
        }

        // Apply 1.06x overscan zoom so inner UV parallax always has safe margin without edge stretching
        double scale = SlideshowMotionController.OVERSCAN_SCALE;
        int srcW = Math.max(1, Math.min(slot.width, (int) Math.round(baseCoverW / scale)));
        int srcH = Math.max(1, Math.min(slot.height, (int) Math.round(baseCoverH / scale)));

        float centerSrcX = (slot.width - srcW) / 2.0f;
        float centerSrcY = (slot.height - srcH) / 2.0f;
        float uvShiftX = (float) (uvParallaxRatio * srcW);
        float maxSrcX = Math.max(0.0f, slot.width - srcW);
        float srcX = Math.max(0.0f, Math.min(maxSrcX, centerSrcX + uvShiftX));
        float srcY = Math.max(0.0f, Math.min(Math.max(0.0f, slot.height - srcH), centerSrcY));

        int destX = (int) Math.round(offsetRatio * screenWidth);
        float clampedAlpha = (float) Math.max(0.0, Math.min(1.0, alpha));

        RenderSystem.enableBlend();
        RenderSystem.defaultBlendFunc();
        RenderSystem.setShaderColor(1.0f, 1.0f, 1.0f, clampedAlpha);
        graphics.blit(
                slot.id,
                destX,
                0,
                screenWidth,
                screenHeight,
                srcX,
                srcY,
                srcW,
                srcH,
                slot.width,
                slot.height
        );
        RenderSystem.setShaderColor(1.0f, 1.0f, 1.0f, 1.0f);
        RenderSystem.disableBlend();
    }

    public static NativeImage decodeImage(byte[] raw) throws IOException {
        try {
            return NativeImage.read(new ByteArrayInputStream(raw));
        } catch (IOException stbError) {
            BufferedImage buffered = ImageIO.read(new ByteArrayInputStream(raw));
            if (buffered == null) {
                throw stbError;
            }
            int w = buffered.getWidth();
            int h = buffered.getHeight();
            if (w <= 0 || h <= 0 || w > MAX_DIMENSION || h > MAX_DIMENSION) {
                return null;
            }
            NativeImage converted = new NativeImage(NativeImage.Format.RGBA, w, h, false);
            for (int y = 0; y < h; y++) {
                for (int x = 0; x < w; x++) {
                    int argb = buffered.getRGB(x, y);
                    int a = (argb >>> 24) & 0xFF;
                    int r = (argb >>> 16) & 0xFF;
                    int g = (argb >>> 8) & 0xFF;
                    int b = argb & 0xFF;
                    converted.setPixelRGBA(x, y, (a << 24) | (b << 16) | (g << 8) | r);
                }
            }
            return converted;
        }
    }

    private static NativeImage createBuiltInDarkBackdrop(int width, int height) {
        NativeImage img = new NativeImage(NativeImage.Format.RGBA, width, height, false);
        for (int y = 0; y < height; y++) {
            float t = (float) y / (float) Math.max(1, height - 1);
            int r = (int) (26 + (14 - 26) * t);
            int g = (int) (32 + (17 - 32) * t);
            int b = (int) (44 + (23 - 44) * t);
            int abgr = (0xFF << 24) | (b << 16) | (g << 8) | r;
            for (int x = 0; x < width; x++) {
                boolean grid = (x % 16 == 0 || y % 16 == 0);
                if (grid) {
                    int gr = Math.min(255, r + 5);
                    int gg = Math.min(255, g + 5);
                    int gb = Math.min(255, b + 6);
                    img.setPixelRGBA(x, y, (0xFF << 24) | (gb << 16) | (gg << 8) | gr);
                } else {
                    img.setPixelRGBA(x, y, abgr);
                }
            }
        }
        return img;
    }

    @Override
    public void close() {
        slots[0].release();
        slots[1].release();
        validSlides.clear();
        initialized = false;
    }
}
