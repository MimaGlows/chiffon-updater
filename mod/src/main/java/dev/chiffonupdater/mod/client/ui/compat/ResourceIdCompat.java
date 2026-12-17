package dev.chiffonupdater.mod.client.ui.compat;

import com.mojang.blaze3d.platform.NativeImage;
import net.minecraft.client.Minecraft;
import net.minecraft.client.renderer.texture.DynamicTexture;
import net.minecraft.resources.ResourceLocation;

import java.util.Objects;

/**
 * Version-adaptation wrapper around Minecraft's resource identifier ({@link ResourceLocation} in 1.21.1;
 * {@code Identifier} in 26.x) and {@link DynamicTexture} GPU lifecycle management.
 */
public final class ResourceIdCompat {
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

    private ResourceIdCompat() {
    }

    public static Id of(String namespace, String path) {
        return new Id(ResourceLocation.fromNamespaceAndPath(
                Objects.requireNonNull(namespace, "namespace"),
                Objects.requireNonNull(path, "path")
        ));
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
            this.texture = new DynamicTexture(image);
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
