package dev.chiffonupdater.neoforge.client.ui.bg;

import com.mojang.blaze3d.systems.RenderSystem;
import com.mojang.blaze3d.vertex.BufferBuilder;
import com.mojang.blaze3d.vertex.BufferUploader;
import com.mojang.blaze3d.vertex.DefaultVertexFormat;
import com.mojang.blaze3d.vertex.Tesselator;
import com.mojang.blaze3d.vertex.VertexFormat;
import dev.chiffonupdater.neoforge.client.runtime.UpdaterFileLogger;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.renderer.GameRenderer;
import org.joml.Matrix4f;

import java.lang.reflect.Method;

/**
 * Isolated soft-bridge adapter for optional MCEF (Minecraft Chromium Embedded Framework) background rendering.
 *
 * <p>Architectural guarantees:
 * <ul>
 *   <li>ZERO compile-time dependency on MCEF; accessed strictly via reflection so missing MCEF never triggers
 *       {@link NoClassDefFoundError}</li>
 *   <li>Gracefully signals failure on uninitialized MCEF, reflection/API exceptions, or {@code > 2000ms}
 *       initial frame timeout so {@link LayeredBackgroundController} seamlessly falls back to slideshow</li>
 *   <li>{@link #close()} ONLY closes the single browser instance created by Chiffon Updater and NEVER invokes
 *       global {@code MCEF.shutdown()}</li>
 * </ul>
 */
public final class McefBackgroundRenderer implements BackgroundRenderer {
    public static final long LOAD_TIMEOUT_MS = 2000L;
    private static final String MCEF_CLASS = "com.cinemamod.mcef.MCEF";

    private final String targetUrl;
    private final boolean muted;
    private final long minFrameIntervalMs;
    private final UpdaterFileLogger logger;

    private Object browser;
    private Method getRendererMethod;
    private Method getTextureIdMethod;
    private Method resizeMethod;
    private Method closeMethod;

    private boolean started;
    private boolean failed;
    private boolean firstFrameReady;
    private long startedAtMs;
    private long lastResizeCheckMs;
    private int lastBrowserW = -1;
    private int lastBrowserH = -1;

    public McefBackgroundRenderer(String targetUrl, boolean muted, int fpsLimit, UpdaterFileLogger logger) {
        this.targetUrl = targetUrl;
        this.muted = muted;
        this.minFrameIntervalMs = Math.max(16L, 1000L / Math.max(5, fpsLimit));
        this.logger = logger;
    }

    /**
     * Checks via reflection whether {@code MCEF.isInitialized()} returns {@code true}.
     * Safe to invoke even when MCEF is absent from the classpath.
     */
    public static boolean isMcefRuntimeInitialized() {
        try {
            Class<?> mcefClass = Class.forName(MCEF_CLASS);
            Method isInit = mcefClass.getMethod("isInitialized");
            Object res = isInit.invoke(null);
            return Boolean.TRUE.equals(res);
        } catch (Throwable t) {
            return false;
        }
    }

    public boolean isFailed() {
        return failed;
    }

    public boolean isReadyToDisplay() {
        return started && !failed && firstFrameReady;
    }

    /**
     * Attempts to start the single isolated MCEF browser instance. Returns {@code false} if MCEF is unavailable,
     * uninitialized, or throws any API error.
     */
    public boolean tryStart(int initialWidth, int initialHeight) {
        if (started || failed) {
            return !failed;
        }
        try {
            Class<?> mcefClass = Class.forName(MCEF_CLASS);
            Method isInit = mcefClass.getMethod("isInitialized");
            if (!Boolean.TRUE.equals(isInit.invoke(null))) {
                fail("MCEF.isInitialized() returned false");
                return false;
            }

            Object created = invokeCreateBrowser(mcefClass, targetUrl, Math.max(320, initialWidth), Math.max(180, initialHeight));
            if (created == null) {
                fail("MCEF.createBrowser returned null");
                return false;
            }

            this.browser = created;
            this.getRendererMethod = created.getClass().getMethod("getRenderer");
            Object rendererObj = getRendererMethod.invoke(created);
            if (rendererObj == null) {
                fail("MCEFBrowser.getRenderer() returned null");
                return false;
            }
            this.getTextureIdMethod = rendererObj.getClass().getMethod("getTextureID");
            this.resizeMethod = findOptionalMethod(created.getClass(), "resize", int.class, int.class);
            this.closeMethod = findOptionalMethod(created.getClass(), "close");

            applyMuteBestEffort(created, muted);

            this.started = true;
            this.startedAtMs = System.currentTimeMillis();
            this.lastBrowserW = initialWidth;
            this.lastBrowserH = initialHeight;
            return true;
        } catch (Throwable t) {
            fail("MCEF soft-bridge initialization error: " + t.getClass().getSimpleName() + ": " + t.getMessage());
            return false;
        }
    }

    @Override
    public void render(GuiGraphics graphics, int screenWidth, int screenHeight, float partialTick) {
        if (failed || browser == null || screenWidth <= 0 || screenHeight <= 0) {
            return;
        }
        long now = System.currentTimeMillis();
        try {
            if (resizeMethod != null && (screenWidth != lastBrowserW || screenHeight != lastBrowserH)
                    && (now - lastResizeCheckMs) >= minFrameIntervalMs) {
                resizeMethod.invoke(browser, screenWidth, screenHeight);
                lastBrowserW = screenWidth;
                lastBrowserH = screenHeight;
                lastResizeCheckMs = now;
            }

            Object rendererObj = getRendererMethod.invoke(browser);
            int texId = rendererObj != null ? ((Number) getTextureIdMethod.invoke(rendererObj)).intValue() : 0;
            if (texId <= 0) {
                if (!firstFrameReady && (now - startedAtMs) > LOAD_TIMEOUT_MS) {
                    fail("MCEF background load timed out after " + LOAD_TIMEOUT_MS + "ms");
                }
                return;
            }

            firstFrameReady = true;
            graphics.flush();
            Matrix4f matrix = graphics.pose().last().pose();
            RenderSystem.setShader(GameRenderer::getPositionTexShader);
            RenderSystem.setShaderColor(1.0f, 1.0f, 1.0f, 1.0f);
            RenderSystem.setShaderTexture(0, texId);
            BufferBuilder buf = Tesselator.getInstance().begin(VertexFormat.Mode.QUADS, DefaultVertexFormat.POSITION_TEX);
            buf.addVertex(matrix, 0.0f, (float) screenHeight, 0.0f).setUv(0.0f, 1.0f);
            buf.addVertex(matrix, (float) screenWidth, (float) screenHeight, 0.0f).setUv(1.0f, 1.0f);
            buf.addVertex(matrix, (float) screenWidth, 0.0f, 0.0f).setUv(1.0f, 0.0f);
            buf.addVertex(matrix, 0.0f, 0.0f, 0.0f).setUv(0.0f, 0.0f);
            BufferUploader.drawWithShader(buf.buildOrThrow());
        } catch (Throwable t) {
            fail("MCEF render failed, falling back to slideshow: " + t.getMessage());
        }
    }

    private void fail(String reason) {
        this.failed = true;
        if (logger != null) {
            logger.warn(reason);
        }
        close();
    }

    private static Object invokeCreateBrowser(Class<?> mcefClass, String url, int w, int h) throws Exception {
        try {
            Method m = mcefClass.getMethod("createBrowser", String.class, boolean.class);
            return m.invoke(null, url, Boolean.FALSE);
        } catch (NoSuchMethodException ignored) {
        }
        try {
            Method m = mcefClass.getMethod("createBrowser", String.class, boolean.class, int.class, int.class);
            return m.invoke(null, url, Boolean.FALSE, w, h);
        } catch (NoSuchMethodException ignored) {
        }
        Method m = mcefClass.getMethod("createBrowser", String.class);
        return m.invoke(null, url);
    }

    private static void applyMuteBestEffort(Object browserObj, boolean muted) {
        try {
            Method m = findOptionalMethod(browserObj.getClass(), "setAudioMuted", boolean.class);
            if (m != null) {
                m.invoke(browserObj, muted);
            }
        } catch (Throwable ignored) {
        }
    }

    private static Method findOptionalMethod(Class<?> cls, String name, Class<?>... params) {
        try {
            return cls.getMethod(name, params);
        } catch (NoSuchMethodException e) {
            return null;
        }
    }

    /**
     * Closes ONLY this single Chiffon-owned MCEF browser instance and releases its GPU texture.
     * Supports both no-arg {@code close()} and JCEF {@code close(boolean)} (passing {@code true}) via reflection (P1-3).
     * NEVER calls global {@code MCEF.shutdown()} so FancyMenu or other MCEF mods remain unaffected.
     */
    @Override
    public void close() {
        Object b = this.browser;
        this.browser = null;
        this.firstFrameReady = false;
        this.closeMethod = null;
        if (b != null) {
            closeBrowserInstance(b);
        }
    }

    /**
     * Reflection helper closing a single browser instance cleanly: tries no-arg {@code close()} first,
     * falling back to {@code close(boolean)} with {@code true} if {@link NoSuchMethodException} is thrown.
     */
    public static boolean closeBrowserInstance(Object browserObj) {
        if (browserObj == null) {
            return false;
        }
        try {
            Method noArgClose = browserObj.getClass().getMethod("close");
            noArgClose.invoke(browserObj);
            return true;
        } catch (NoSuchMethodException noArgMissing) {
            try {
                Method forceClose = browserObj.getClass().getMethod("close", boolean.class);
                forceClose.invoke(browserObj, Boolean.TRUE);
                return true;
            } catch (Throwable ignored) {
                return false;
            }
        } catch (Throwable ignored) {
            return false;
        }
    }
}
