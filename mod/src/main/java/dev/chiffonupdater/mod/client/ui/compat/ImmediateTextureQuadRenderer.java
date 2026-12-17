package dev.chiffonupdater.mod.client.ui.compat;

//? if <26.1 {
import com.mojang.blaze3d.systems.RenderSystem;
import com.mojang.blaze3d.vertex.BufferBuilder;
import com.mojang.blaze3d.vertex.BufferUploader;
import com.mojang.blaze3d.vertex.DefaultVertexFormat;
import com.mojang.blaze3d.vertex.Tesselator;
import com.mojang.blaze3d.vertex.VertexFormat;
import net.minecraft.client.renderer.GameRenderer;
import org.joml.Matrix4f;
//?}

/**
 * Isolated immediate-mode OpenGL texture quad renderer used by {@code McefBackgroundRenderer} on 1.21.1.
 *
 * <p>On Minecraft 26.x, legacy immediate-mode {@code Tesselator}/{@code BufferUploader} APIs are removed;
 * this adapter isolates those imports at compile time and returns {@code false} so
 * {@code McefBackgroundRenderer} gracefully falls back to {@code SlideshowBackgroundRenderer}.
 */
public final class ImmediateTextureQuadRenderer {
    private ImmediateTextureQuadRenderer() {
    }

    public static boolean isSupported() {
        //? if >=26.1 {
        /*return false;
        *///?} else {
        return true;
        //?}
    }

    public static boolean drawFullScreenTextureQuad(UiCanvasAdapter canvas, int glTextureId, int screenWidth, int screenHeight) {
        //? if >=26.1 {
        /*return false;
        *///?} else {
        canvas.flush();
        Matrix4f matrix = canvas.raw().pose().last().pose();
        RenderSystem.setShader(GameRenderer::getPositionTexShader);
        RenderSystem.setShaderColor(1.0f, 1.0f, 1.0f, 1.0f);
        RenderSystem.setShaderTexture(0, glTextureId);
        BufferBuilder buf = Tesselator.getInstance().begin(VertexFormat.Mode.QUADS, DefaultVertexFormat.POSITION_TEX);
        buf.addVertex(matrix, 0.0f, (float) screenHeight, 0.0f).setUv(0.0f, 1.0f);
        buf.addVertex(matrix, (float) screenWidth, (float) screenHeight, 0.0f).setUv(1.0f, 1.0f);
        buf.addVertex(matrix, (float) screenWidth, 0.0f, 0.0f).setUv(1.0f, 0.0f);
        buf.addVertex(matrix, 0.0f, 0.0f, 0.0f).setUv(0.0f, 0.0f);
        BufferUploader.drawWithShader(buf.buildOrThrow());
        return true;
        //?}
    }
}
