package dev.chiffonupdater.core.handshake;

import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;

import java.security.PrivateKey;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Wire envelope returned by {@code GET /pack/handshake} or hosted as a static {@code handshake.json} (§12.3, FR-3.19b).
 *
 * <p>Uses {@code payload_b64 + sig} so Key B signs the exact raw payload bytes without JSON canonicalization drift.
 */
public record HandshakeEnvelope(
        int schemaVersion,
        String payloadB64,
        String sig
) {
    public static final int CURRENT_SCHEMA_VERSION = 1;

    public HandshakeEnvelope {
        if (schemaVersion != CURRENT_SCHEMA_VERSION) {
            throw new IllegalArgumentException("Unsupported handshake envelope schema_version: " + schemaVersion);
        }
        Objects.requireNonNull(payloadB64, "payloadB64");
        Objects.requireNonNull(sig, "sig");
        if (payloadB64.isBlank()) {
            throw new IllegalArgumentException("payload_b64 must not be blank");
        }
        if (sig.isBlank()) {
            throw new IllegalArgumentException("sig must not be blank");
        }
    }

    public static HandshakeEnvelope sign(HandshakePayload payload, PrivateKey keyBPrivate) {
        Objects.requireNonNull(payload, "payload");
        return signRawPayload(payload.toUtf8Bytes(), keyBPrivate);
    }

    public static HandshakeEnvelope signRawPayload(byte[] rawPayloadBytes, PrivateKey keyBPrivate) {
        Objects.requireNonNull(rawPayloadBytes, "rawPayloadBytes");
        Objects.requireNonNull(keyBPrivate, "keyBPrivate");
        String payloadB64 = Base64.getEncoder().encodeToString(rawPayloadBytes);
        String sigB64 = Ed25519Signer.signBase64(rawPayloadBytes, keyBPrivate);
        return new HandshakeEnvelope(CURRENT_SCHEMA_VERSION, payloadB64, sigB64);
    }

    public static HandshakeEnvelope parse(byte[] rawEnvelopeBytes) {
        Objects.requireNonNull(rawEnvelopeBytes, "rawEnvelopeBytes");
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(rawEnvelopeBytes);
        } catch (JsonParseException e) {
            throw new HandshakeVerificationException(
                    HandshakeVerificationException.ErrorCode.INVALID_ENVELOPE,
                    "Handshake response is not valid JSON: " + e.getMessage(),
                    e
            );
        }

        int schemaVersion = CURRENT_SCHEMA_VERSION;
        JsonValue svVal = root.get("schema_version");
        if (svVal != null && !(svVal instanceof JsonValue.JsonNull)) {
            if (!(svVal instanceof JsonValue.JsonNumber num) || !num.isInteger()) {
                throw new HandshakeVerificationException(
                        HandshakeVerificationException.ErrorCode.INVALID_ENVELOPE,
                        "Handshake envelope 'schema_version' must be an integer"
                );
            }
            try {
                schemaVersion = num.asIntExact();
            } catch (NumberFormatException e) {
                throw new HandshakeVerificationException(
                        HandshakeVerificationException.ErrorCode.INVALID_ENVELOPE,
                        "Handshake envelope 'schema_version' out of range",
                        e
                );
            }
            if (schemaVersion != CURRENT_SCHEMA_VERSION) {
                throw new HandshakeVerificationException(
                        HandshakeVerificationException.ErrorCode.INVALID_ENVELOPE,
                        "Unsupported handshake envelope schema_version: " + schemaVersion
                );
            }
        }

        String payloadB64 = requireNonBlankString(root, "payload_b64");
        String sig = requireNonBlankString(root, "sig");
        return new HandshakeEnvelope(schemaVersion, payloadB64, sig);
    }

    public byte[] decodePayloadBytes() {
        try {
            return Base64.getDecoder().decode(payloadB64.trim());
        } catch (IllegalArgumentException e) {
            throw new HandshakeVerificationException(
                    HandshakeVerificationException.ErrorCode.INVALID_ENVELOPE,
                    "Handshake envelope 'payload_b64' is not valid Base64",
                    e
            );
        }
    }

    public JsonValue.JsonObject toJson() {
        Map<String, JsonValue> map = new LinkedHashMap<>();
        map.put("schema_version", JsonValue.JsonNumber.of(schemaVersion));
        map.put("payload_b64", new JsonValue.JsonString(payloadB64));
        map.put("sig", new JsonValue.JsonString(sig));
        return new JsonValue.JsonObject(map);
    }

    public byte[] toPrettyUtf8Bytes() {
        return JsonWriter.writePrettyBytes(toJson());
    }

    private static String requireNonBlankString(JsonValue.JsonObject obj, String field) {
        JsonValue val = obj.get(field);
        if (!(val instanceof JsonValue.JsonString str) || str.value().isBlank()) {
            throw new HandshakeVerificationException(
                    HandshakeVerificationException.ErrorCode.INVALID_ENVELOPE,
                    "Handshake envelope missing required string field '" + field + "'"
            );
        }
        return str.value();
    }
}
