package dev.chiffonupdater.core.json;

/**
 * Thrown when input is not strictly valid RFC 8259 JSON or violates strict parsing constraints
 * (e.g. duplicate object keys, invalid UTF-8, excessive nesting depth).
 */
public final class JsonParseException extends RuntimeException {
    private final int line;
    private final int column;
    private final int offset;

    public JsonParseException(String message, int line, int column, int offset) {
        super(message + " (at line " + line + ", column " + column + ")");
        this.line = line;
        this.column = column;
        this.offset = offset;
    }

    public JsonParseException(String message, Throwable cause) {
        super(message, cause);
        this.line = 1;
        this.column = 1;
        this.offset = 0;
    }

    public int getLine() {
        return line;
    }

    public int getColumn() {
        return column;
    }

    public int getOffset() {
        return offset;
    }
}
