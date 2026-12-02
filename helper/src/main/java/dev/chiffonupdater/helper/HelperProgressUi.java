package dev.chiffonupdater.helper;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.GraphicsEnvironment;
import java.lang.reflect.InvocationTargetException;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.SwingUtilities;
import javax.swing.WindowConstants;

/**
 * Lightweight, zero-dependency Swing progress indicator for the standalone commit helper process.
 *
 * <p>Gives players clear visual feedback ("正在应用更新 123/415，请勿启动游戏") between game exit and
 * commit completion so they do not prematurely relaunch Minecraft while files are being replaced.
 * Automatically degrades to {@link #NO_OP} in headless or test environments.
 */
public interface HelperProgressUi extends AutoCloseable {
    HelperProgressUi NO_OP = new HelperProgressUi() {
        @Override
        public void onWaitingForGameExit(String targetVersion) {
        }

        @Override
        public void onVerifyingStaging(String targetVersion, int totalOps) {
        }

        @Override
        public void onCommitProgress(String targetVersion, int completed, int total, String currentPath) {
        }

        @Override
        public void onCommitFinished(String targetVersion, boolean succeeded, boolean willRelaunch, String detail) {
        }

        @Override
        public void close() {
        }
    };

    void onWaitingForGameExit(String targetVersion);

    void onVerifyingStaging(String targetVersion, int totalOps);

    void onCommitProgress(String targetVersion, int completed, int total, String currentPath);

    void onCommitFinished(String targetVersion, boolean succeeded, boolean willRelaunch, String detail);

    @Override
    void close();

    /**
     * Creates a Swing desktop progress window when a graphical display is available, or returns
     * {@link #NO_OP} in headless/CI environments or if {@code -Dchiffon.helper.noUi=true} is set.
     */
    static HelperProgressUi createIfSupported() {
        if (Boolean.getBoolean("chiffon.helper.noUi")
                || "true".equalsIgnoreCase(System.getenv("CHIFFON_HELPER_NO_UI"))) {
            return NO_OP;
        }
        try {
            if (GraphicsEnvironment.isHeadless()) {
                return NO_OP;
            }
            return new SwingHelperProgressUi();
        } catch (Throwable ignored) {
            return NO_OP;
        }
    }

    final class SwingHelperProgressUi implements HelperProgressUi {
        private static final Color BG_DARK = new Color(0x16, 0x18, 0x1D);
        private static final Color FG_PRIMARY = new Color(0xF2, 0xF4, 0xF8);
        private static final Color FG_SECONDARY = new Color(0xB4, 0xBC, 0xC8);
        private static final Color FG_ACCENT = new Color(0x4F, 0x9C, 0xF9);
        private static final Color FG_OK = new Color(0x52, 0xD1, 0x8A);
        private static final Color FG_ERR = new Color(0xFF, 0x6B, 0x6B);
        private static final long MIN_UI_UPDATE_INTERVAL_MS = 40L;

        private final AtomicBoolean closed = new AtomicBoolean(false);
        private volatile JFrame frame;
        private volatile JLabel titleLabel;
        private volatile JLabel subtitleLabel;
        private volatile JLabel detailLabel;
        private volatile JProgressBar progressBar;
        private volatile long lastProgressPaintMs = 0L;

        SwingHelperProgressUi() {
            try {
                SwingUtilities.invokeAndWait(this::initUiOnEdt);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (InvocationTargetException ignored) {
            }
        }

        private void initUiOnEdt() {
            JFrame f = new JFrame("Chiffon Updater - 正在应用更新");
            f.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
            f.setResizable(false);
            f.setAlwaysOnTop(true);

            JPanel root = new JPanel();
            root.setLayout(new BoxLayout(root, BoxLayout.Y_AXIS));
            root.setBackground(BG_DARK);
            root.setBorder(BorderFactory.createEmptyBorder(16, 20, 16, 20));
            root.setPreferredSize(new Dimension(480, 146));

            JLabel title = new JLabel("正在准备应用更新，请勿启动游戏…");
            title.setForeground(FG_PRIMARY);
            title.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 14));
            title.setAlignmentX(JLabel.LEFT_ALIGNMENT);

            JLabel subtitle = new JLabel("请等待此窗口自动关闭后再启动游戏");
            subtitle.setForeground(FG_SECONDARY);
            subtitle.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 12));
            subtitle.setAlignmentX(JLabel.LEFT_ALIGNMENT);

            JProgressBar bar = new JProgressBar(0, 100);
            bar.setIndeterminate(true);
            bar.setStringPainted(true);
            bar.setString("准备中…");
            bar.setForeground(FG_ACCENT);
            bar.setBackground(new Color(0x28, 0x2C, 0x35));
            bar.setBorderPainted(false);
            bar.setMaximumSize(new Dimension(Integer.MAX_VALUE, 22));
            bar.setAlignmentX(JProgressBar.LEFT_ALIGNMENT);

            JLabel detail = new JLabel(" ");
            detail.setForeground(FG_SECONDARY);
            detail.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
            detail.setAlignmentX(JLabel.LEFT_ALIGNMENT);

            root.add(title);
            root.add(Box.createVerticalStrut(4));
            root.add(subtitle);
            root.add(Box.createVerticalStrut(12));
            root.add(bar);
            root.add(Box.createVerticalStrut(8));
            root.add(detail);

            f.getContentPane().setLayout(new BorderLayout());
            f.getContentPane().add(root, BorderLayout.CENTER);
            f.pack();
            f.setLocationRelativeTo(null);
            f.setVisible(true);

            this.frame = f;
            this.titleLabel = title;
            this.subtitleLabel = subtitle;
            this.progressBar = bar;
            this.detailLabel = detail;
        }

        @Override
        public void onWaitingForGameExit(String targetVersion) {
            if (closed.get() || frame == null) {
                return;
            }
            String ver = targetVersion != null ? targetVersion : "";
            SwingUtilities.invokeLater(() -> {
                if (closed.get() || frame == null) {
                    return;
                }
                titleLabel.setText("正在等待游戏退出（目标版本 " + ver + "）…");
                subtitleLabel.setText("请勿重复启动游戏，游戏完全关闭后将自动应用更新");
                progressBar.setIndeterminate(true);
                progressBar.setString("等待游戏进程释放文件…");
                detailLabel.setText(" ");
            });
        }

        @Override
        public void onVerifyingStaging(String targetVersion, int totalOps) {
            if (closed.get() || frame == null) {
                return;
            }
            String ver = targetVersion != null ? targetVersion : "";
            SwingUtilities.invokeLater(() -> {
                if (closed.get() || frame == null) {
                    return;
                }
                titleLabel.setText("正在校验并应用更新 " + ver + "，请勿启动游戏");
                subtitleLabel.setText("共 " + totalOps + " 项文件操作，请等待本窗口自动关闭");
                progressBar.setIndeterminate(true);
                progressBar.setString("校验暂存文件完整性…");
                detailLabel.setText(" ");
            });
        }

        @Override
        public void onCommitProgress(String targetVersion, int completed, int total, String currentPath) {
            if (closed.get() || frame == null) {
                return;
            }
            long now = System.currentTimeMillis();
            if (completed < total && (now - lastProgressPaintMs) < MIN_UI_UPDATE_INTERVAL_MS) {
                return;
            }
            lastProgressPaintMs = now;
            String ver = targetVersion != null ? targetVersion : "";
            int safeTotal = Math.max(1, total);
            int safeDone = Math.max(0, Math.min(completed, safeTotal));
            int pct = (int) Math.round((safeDone * 100.0) / safeTotal);
            String elided = elidePath(currentPath, 58);

            SwingUtilities.invokeLater(() -> {
                if (closed.get() || frame == null) {
                    return;
                }
                titleLabel.setText("正在应用更新 " + ver + "（" + safeDone + "/" + safeTotal + "），请勿启动游戏");
                progressBar.setIndeterminate(false);
                progressBar.setMaximum(safeTotal);
                progressBar.setValue(safeDone);
                progressBar.setString(safeDone + " / " + safeTotal + " (" + pct + "%)");
                detailLabel.setText(elided);
            });
        }

        @Override
        public void onCommitFinished(String targetVersion, boolean succeeded, boolean willRelaunch, String detail) {
            if (closed.get() || frame == null) {
                return;
            }
            String ver = targetVersion != null ? targetVersion : "";
            SwingUtilities.invokeLater(() -> {
                if (closed.get() || frame == null) {
                    return;
                }
                progressBar.setIndeterminate(false);
                if (succeeded) {
                    titleLabel.setForeground(FG_OK);
                    titleLabel.setText("更新 " + ver + " 已应用完成！");
                    subtitleLabel.setText(willRelaunch ? "正在重新启动游戏…" : "现在可以从启动器启动游戏了");
                    progressBar.setValue(progressBar.getMaximum());
                    progressBar.setString("100% 完成");
                    detailLabel.setText(" ");
                } else {
                    titleLabel.setForeground(FG_ERR);
                    titleLabel.setText("更新应用失败（已回滚恢复）");
                    subtitleLabel.setText("请重新启动游戏查看详细诊断信息");
                    progressBar.setString("已回滚");
                    detailLabel.setText(elidePath(detail, 58));
                }
            });
            try {
                Thread.sleep(succeeded && !willRelaunch ? 1500L : 800L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        @Override
        public void close() {
            if (!closed.compareAndSet(false, true)) {
                return;
            }
            JFrame f = this.frame;
            this.frame = null;
            if (f != null) {
                try {
                    if (SwingUtilities.isEventDispatchThread()) {
                        f.setVisible(false);
                        f.dispose();
                    } else {
                        SwingUtilities.invokeAndWait(() -> {
                            f.setVisible(false);
                            f.dispose();
                        });
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (InvocationTargetException ignored) {
                }
            }
        }

        private static String elidePath(String raw, int maxLen) {
            if (raw == null || raw.isBlank()) {
                return " ";
            }
            if (raw.length() <= maxLen) {
                return raw;
            }
            int keep = Math.max(8, maxLen - 3);
            return "..." + raw.substring(raw.length() - keep);
        }
    }
}
