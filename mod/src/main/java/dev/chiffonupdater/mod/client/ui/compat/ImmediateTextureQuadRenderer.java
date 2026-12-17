package dev.chiffonupdater.mod.client.ui.compat;

import com.mojang.blaze3d.systems.RenderSystem;
import com.mojang.blaze3d.vertex.BufferBuilder;
import com.mojang.blaze3d.vertex.BufferUploader;
import com.mojang.blaze3d.vertex.DefaultVertexFormat;
import com.mojang.blaze3d.vertex.Tesselator;
import com.mojang.blaze3d.vertex.VertexFormat;
import net.minecraft.client.renderer.GameRenderer;
import org.joml.Matrix4f;

/**
 * Isolated immediate-mode OpenGL texture quad renderer used by {@code McefBackgroundRenderer} on 1.21.1.
 *
 * <p>Kept strictly separate from background lifecycle orchestration so Minecraft 26.x's {@code RenderPipeline}
 * replacement only touches this single adapter class.
 */
public final class ImmediateTextureQuadRenderer {
    private ImmediateTextureQuadRenderer() {
    }

    public static void drawFullScreenTextureQuad(UiCanvasAdapter canvas, int glTextureId, int screenWidth, int screenHeight) {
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
    }
}
