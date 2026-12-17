package dev.chiffonupdater.mod.client.ui.compat;

import com.mojang.blaze3d.platform.NativeImage;
import net.minecraft.client.Minecraft;
import net.minecraft.client.renderer.texture.DynamicTexture;
//? if >=26.1 {
/*import net.minecraft.resources.Identifier;
*///?} else {
import net.minecraft.resources.ResourceLocation;
//?}

import java.util.Objects;

/**
 * Version-adaptation wrapper around Minecraft's resource identifier ({@code ResourceLocation} in 1.21.1;
 * {@code Identifier} in 26.x), {@link NativeImage} ABGR pixel writes, and {@link DynamicTexture} GPU lifecycle.
 */
public final class ResourceIdCompat {
    //? if >=26.1 {
    /*public record Id(Identifier nativeId) {
        public Id {
            Objects.requireNonNull(nativeId, "nativeId");
        }

        public String namespace() {
            return nativeId.getNamespace();
        }

        public String path() {
            return nativeId.getPath();
        }
    }
    *///?} else {
    public record Id(ResourceLocation nativeId) {
        public Id {
            Objects.requireNonNull(nativeId, "nativeId");
        }

        public String namespace() {
            return nativeId.getNamespace();
        }

        public String path() {
            return nativeId.getPath();
        }
    }
    //?}

    private ResourceIdCompat() {
    }

    public static Id of(String namespace, String path) {
        String ns = Objects.requireNonNull(namespace, "namespace");
        String p = Objects.requireNonNull(path, "path");
        //? if >=26.1 {
        /*return new Id(Identifier.fromNamespaceAndPath(ns, p));
        *///?} else {
        return new Id(ResourceLocation.fromNamespaceAndPath(ns, p));
        //?}
    }

    public static void setPixelAbgr(NativeImage image, int x, int y, int abgr) {
        //? if >=26.1 {
        /*image.setPixelABGR(x, y, abgr);
        *///?} else {
        image.setPixelRGBA(x, y, abgr);
        //?}
    }

    public static boolean resourceExists(Id id) {
        if (id == null) {
            return false;
        }
        try {
            Minecraft mc = Minecraft.getInstance();
            return mc != null
                    && mc.getResourceManager() != null
                    && mc.getResourceManager().getResource(id.nativeId()).isPresent();
        } catch (Throwable ignored) {
            return false;
        }
    }

    /**
     * Reusable dynamic GPU texture slot isolating {@link DynamicTexture} construction and
     * {@code TextureManager} registration/release for 1.21.1 vs 26.x.
     */
    public static final class DynamicTextureHandle implements AutoCloseable {
        private final Id id;
        private DynamicTexture texture;
        private int width = 1;
        private int height = 1;

        public DynamicTextureHandle(Id id) {
            this.id = Objects.requireNonNull(id, "id");
        }

        public Id id() {
            return id;
        }

        public boolean isLoaded() {
            return texture != null;
        }

        public int width() {
            return width;
        }

        public int height() {
            return height;
        }

        public void upload(NativeImage image) {
            Objects.requireNonNull(image, "image");
            release();
            this.width = Math.max(1, image.getWidth());
            this.height = Math.max(1, image.getHeight());
            //? if >=26.1 {
            /*this.texture = new DynamicTexture(() -> id.nativeId().toString(), image);
            *///?} else {
            this.texture = new DynamicTexture(image);
            //?}
            Minecraft mc = Minecraft.getInstance();
            if (mc != null && mc.getTextureManager() != null) {
                mc.getTextureManager().register(id.nativeId(), this.texture);
            }
        }

        public void release() {
            if (texture != null) {
                try {
                    Minecraft mc = Minecraft.getInstance();
                    if (mc != null && mc.getTextureManager() != null) {
                        mc.getTextureManager().release(id.nativeId());
                    }
                } catch (Throwable ignored) {
                }
                try {
                    texture.close();
                } catch (Throwable ignored) {
                }
                texture = null;
            }
            this.width = 1;
            this.height = 1;
        }

        @Override
        public void close() {
            release();
        }
    }
}
