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

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Multi-image Minecraft {@link GuiGraphics} slideshow background renderer with:
 * <ul>
 *   <li>Aspect-ratio-preserving Cover center crop + smooth Alpha cross-fade</li>
 *   <li>Strict VRAM cap: at most 2 {@link DynamicTexture} instances live in GPU memory simultaneously;
 *       the outgoing texture is immediately released and closed as soon as the fade completes</li>
 *   <li>Strict per-slide guard: skips missing, corrupt, {@code > 4 MiB}, or {@code > 4096px} images
 *       without ever displaying purple/black missing textures</li>
 *   <li>Backward compatibility: falls back to legacy single {@code config/chiffon-updater/background.{png,jpg,jpeg,webp}}
 *       (<= 8 MiB) and finally a built-in dark backdrop if no valid slideshow images exist</li>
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

        TextureSlot(ResourceLocation id) {
            this.id = id;
        }

        boolean isLoaded() {
            return texture != null;
        }

        void upload(NativeImage image) {
            release();
            this.width = Math.max(1, image.getWidth());
            this.height = Math.max(1, image.getHeight());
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
        }
    }

    private final Path backgroundDir;
    private final List<Path> configuredSlides;
    private final long intervalMs;
    private final long fadeMs;
    private final UpdaterFileLogger logger;

    private final TextureSlot[] slots = {new TextureSlot(SLOT_0_ID), new TextureSlot(SLOT_1_ID)};
    private int currentSlotIdx = 0;
    private int outgoingSlotIdx = -1;

    private boolean initialized;
    private boolean usingSlideshowList;
    private int currentSlideIndex = -1;
    private long lastSwitchTimeMs = 0L;
    private long fadeStartTimeMs = 0L;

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
        if (config != null && !config.images().isEmpty()) {
            for (String rel : config.images()) {
                Path p = backgroundDir.resolve(rel).normalize();
                if (p.startsWith(backgroundDir)) {
                    resolved.add(p);
                }
            }
            this.intervalMs = config.intervalSeconds() * 1000L;
            this.fadeMs = config.fadeMs();
        } else {
            this.intervalMs = BackgroundConfig.FallbackSlideshowConfig.DEFAULT_INTERVAL_SECONDS * 1000L;
            this.fadeMs = BackgroundConfig.FallbackSlideshowConfig.DEFAULT_FADE_MS;
        }
        this.configuredSlides = List.copyOf(resolved);
    }

    @Override
    public void render(GuiGraphics graphics, int screenWidth, int screenHeight, float partialTick) {
        if (screenWidth <= 0 || screenHeight <= 0) {
            return;
        }
        long now = System.currentTimeMillis();
        ensureInitialized(now);

        if (usingSlideshowList && configuredSlides.size() > 1 && outgoingSlotIdx < 0
                && (now - lastSwitchTimeMs) >= intervalMs) {
            advanceToNextValidSlide(now);
        }

        if (outgoingSlotIdx >= 0) {
            float alpha = fadeMs <= 0L ? 1.0f : Math.min(1.0f, (float) (now - fadeStartTimeMs) / (float) fadeMs);
            if (alpha >= 1.0f) {
                // Immediately release outgoing GPU texture so at most 1 texture rests in VRAM
                slots[outgoingSlotIdx].release();
                outgoingSlotIdx = -1;
                drawSlotCover(graphics, slots[currentSlotIdx], screenWidth, screenHeight, 1.0f);
            } else {
                drawSlotCover(graphics, slots[outgoingSlotIdx], screenWidth, screenHeight, 1.0f);
                drawSlotCover(graphics, slots[currentSlotIdx], screenWidth, screenHeight, alpha);
            }
        } else {
            drawSlotCover(graphics, slots[currentSlotIdx], screenWidth, screenHeight, 1.0f);
        }
    }

    private void ensureInitialized(long now) {
        if (initialized) {
            return;
        }
        initialized = true;
        lastSwitchTimeMs = now;

        // 1. Try configured slideshow list (<= 4 MiB per slide)
        if (!configuredSlides.isEmpty()) {
            for (int i = 0; i < configuredSlides.size(); i++) {
                NativeImage img = tryDecodeFile(configuredSlides.get(i), MAX_SLIDE_BYTES);
                if (img != null) {
                    slots[currentSlotIdx].upload(img);
                    currentSlideIndex = i;
                    usingSlideshowList = true;
                    return;
                }
            }
        }

        // 2. Downward compatibility: legacy single config/chiffon-updater/background.{png,jpg,jpeg,webp}
        if (Files.isDirectory(backgroundDir)) {
            for (String candidateName : LEGACY_SINGLE_CANDIDATES) {
                Path candidate = backgroundDir.resolve(candidateName);
                if (Files.isRegularFile(candidate)) {
                    NativeImage img = tryDecodeFile(candidate, MAX_LEGACY_SINGLE_BYTES);
                    if (img != null) {
                        slots[currentSlotIdx].upload(img);
                        usingSlideshowList = false;
                        return;
                    }
                }
            }
        }

        // 3. Built-in dark backdrop fallback (never purple/black missing texture)
        slots[currentSlotIdx].upload(createBuiltInDarkBackdrop(256, 144));
        usingSlideshowList = false;
    }

    private void advanceToNextValidSlide(long now) {
        int total = configuredSlides.size();
        for (int offset = 1; offset < total; offset++) {
            int nextIdx = (currentSlideIndex + offset) % total;
            NativeImage nextImg = tryDecodeFile(configuredSlides.get(nextIdx), MAX_SLIDE_BYTES);
            if (nextImg != null) {
                int incomingSlot = 1 - currentSlotIdx;
                slots[incomingSlot].upload(nextImg);
                if (fadeMs <= 0L) {
                    slots[currentSlotIdx].release();
                    currentSlotIdx = incomingSlot;
                    outgoingSlotIdx = -1;
                } else {
                    outgoingSlotIdx = currentSlotIdx;
                    currentSlotIdx = incomingSlot;
                    fadeStartTimeMs = now;
                }
                currentSlideIndex = nextIdx;
                lastSwitchTimeMs = now;
                return;
            }
        }
        // No other valid slides available; keep current slide without retrying every frame
        lastSwitchTimeMs = now;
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

    private static void drawSlotCover(
            GuiGraphics graphics,
            TextureSlot slot,
            int screenWidth,
            int screenHeight,
            float alpha
    ) {
        if (slot == null || !slot.isLoaded()) {
            graphics.fill(0, 0, screenWidth, screenHeight, 0xFF101318);
            return;
        }
        double imgAspect = (double) slot.width / (double) slot.height;
        double winAspect = (double) screenWidth / (double) screenHeight;

        float srcX;
        float srcY;
        int srcW;
        int srcH;
        if (imgAspect > winAspect) {
            srcH = slot.height;
            srcW = Math.max(1, (int) Math.round(slot.height * winAspect));
            srcX = (slot.width - srcW) / 2.0f;
            srcY = 0.0f;
        } else {
            srcW = slot.width;
            srcH = Math.max(1, (int) Math.round(slot.width / winAspect));
            srcX = 0.0f;
            srcY = (slot.height - srcH) / 2.0f;
        }

        RenderSystem.enableBlend();
        RenderSystem.defaultBlendFunc();
        RenderSystem.setShaderColor(1.0f, 1.0f, 1.0f, Math.max(0.0f, Math.min(1.0f, alpha)));
        graphics.blit(
                slot.id,
                0,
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
        outgoingSlotIdx = -1;
        initialized = false;
    }
}
