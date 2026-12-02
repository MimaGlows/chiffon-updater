package dev.chiffonupdater.core.security;

import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class HostPolicyTest {

    private final HostPolicy policy = new HostPolicy(List.of(
            "cdn.example.com",
            "registry.npmmirror.com"
    ));

    @Test
    void allowsWhitelistedHttpsHostsCaseInsensitively() {
        URI uri = policy.validateAllowedUrl("https://CDN.EXAMPLE.COM/pack/release.json");
        assertEquals("CDN.EXAMPLE.COM", uri.getHost());
    }

    @Test
    void a22_rejectsNonWhitelistedHostSubdomainSpoofingPlainHttpAndUserinfo() {
        SecurityPolicyException unknownHost = assertThrows(SecurityPolicyException.class, () ->
                policy.validateAllowedUrl("https://evil.example.org/pack/release.json")
        );
        assertEquals(SecurityErrorCode.HOST_NOT_ALLOWED, unknownHost.getErrorCode());

        SecurityPolicyException suffixSpoof = assertThrows(SecurityPolicyException.class, () ->
                policy.validateAllowedUrl("https://cdn.example.com.evil.org/pack/release.json")
        );
        assertEquals(SecurityErrorCode.HOST_NOT_ALLOWED, suffixSpoof.getErrorCode());

        SecurityPolicyException prefixSpoof = assertThrows(SecurityPolicyException.class, () ->
                policy.validateAllowedUrl("https://sub.cdn.example.com/pack/release.json")
        );
        assertEquals(SecurityErrorCode.HOST_NOT_ALLOWED, prefixSpoof.getErrorCode());

        SecurityPolicyException plainHttp = assertThrows(SecurityPolicyException.class, () ->
                policy.validateAllowedUrl("http://cdn.example.com/pack/release.json")
        );
        assertEquals(SecurityErrorCode.INSECURE_SCHEME, plainHttp.getErrorCode());

        SecurityPolicyException userInfoPhishing = assertThrows(SecurityPolicyException.class, () ->
                policy.validateAllowedUrl("https://cdn.example.com@evil.org/pack/release.json")
        );
        assertEquals(SecurityErrorCode.INVALID_URL, userInfoPhishing.getErrorCode());
    }
}
