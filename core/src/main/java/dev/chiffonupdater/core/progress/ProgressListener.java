package dev.chiffonupdater.core.progress;

/**
 * Subscriber interface receiving immutable {@link ProgressSnapshot} updates on background worker threads.
 */
@FunctionalInterface
public interface ProgressListener {
    void onProgress(ProgressSnapshot snapshot);
}
