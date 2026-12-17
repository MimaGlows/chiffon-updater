package dev.chiffonupdater.mod.client.ui.bg;

import dev.chiffonupdater.client.port.ClientLogger;
import dev.chiffonupdater.client.port.WebBackgroundBridge;
import dev.chiffonupdater.mod.client.ui.compat.ImmediateTextureQuadRenderer;
import dev.chiffonupdater.mod.client.ui.compat.UiCanvasAdapter;

import java.lang.reflect.Method;
import java.util.function.BooleanSupplier;

/**
 * Isolated soft-bridge adapter for optional MCEF (Minecraft Chromium Embedded Framework) background rendering.
 *
 * <p>Implements {@link WebBackgroundBridge} with ZERO compile-time dependency on MCEF and ZERO direct
 * loader {@code ModList} references; delegates 1.21.1 immediate-mode OpenGL drawing to
 * {@link ImmediateTextureQuadRenderer}.
 */
public final class McefBackgroundRenderer implements WebBackgroundBridge {
    public static final long LOAD_TIMEOUT_MS = 2000L;
    private static final String MCEF_CLASS = "com.cinemamod.mcef.MCEF";

    private final BooleanSupplier modPresentProbe;
    private final ClientLogger logger;

    private long minFrameIntervalMs = 33L;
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

    public McefBackgroundRenderer(BooleanSupplier modPresentProbe, ClientLogger logger) {
        this.modPresentProbe = modPresentProbe != null ? modPresentProbe : () -> false;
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

    @Override
    public boolean isModPresent() {
        try {
            return modPresentProbe.getAsBoolean();
        } catch (Throwable ignored) {
            return false;
        }
    }

    @Override
    public boolean isRuntimeInitialized() {
        return isModPresent() && isMcefRuntimeInitialized();
    }

    @Override
    public boolean isFailed() {
        return failed;
    }

    @Override
    public boolean isReadyToDisplay() {
        return started && !failed && firstFrameReady;
    }

    @Override
    public boolean tryStart(String targetUrl, boolean muted, int fpsLimit, int initialWidth, int initialHeight) {
        if (started || failed) {
            return !failed;
        }
        if (!ImmediateTextureQuadRenderer.isSupported()) {
            fail("MCEF immediate-mode GL quad rendering is disabled on Minecraft 26.x; gracefully falling back to slideshow");
            return false;
        }
        this.minFrameIntervalMs = Math.max(16L, 1000L / Math.max(5, fpsLimit));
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
    public boolean renderFrame(Object platformCanvas, int screenWidth, int screenHeight, float partialTick) {
        if (failed || browser == null || screenWidth <= 0 || screenHeight <= 0 || !(platformCanvas instanceof UiCanvasAdapter canvas)) {
            return false;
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
                return false;
            }

            firstFrameReady = true;
            if (!ImmediateTextureQuadRenderer.drawFullScreenTextureQuad(canvas, texId, screenWidth, screenHeight)) {
                fail("MCEF immediate-mode GL quad renderer unavailable on this Minecraft version; falling back to slideshow");
                return false;
            }
            return true;
        } catch (Throwable t) {
            fail("MCEF render failed, falling back to slideshow: " + t.getMessage());
            return false;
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

    @Override
    public void close() {
        Object b = this.browser;
        this.browser = null;
        this.firstFrameReady = false;
        this.started = false;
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
