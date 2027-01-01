package com.tenantguard.unit;

import com.auth0.jwt.JWT;
import com.auth0.jwt.exceptions.JWTVerificationException;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.tenantguard.security.JwtService;
import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class JwtServiceTest {

    private static final String VALID_SECRET = "0123456789abcdef0123456789abcdef";
    private static final String ISSUER = "tenant-guard-api";

    @Test
    void rejectsSecretShorterThan32Bytes() {
        assertThrows(IllegalStateException.class, () -> new JwtService("too-short-secret", ISSUER, 1800));
        assertThrows(IllegalStateException.class, () -> new JwtService(null, ISSUER, 1800));
    }

    @Test
    void rejectsNonPositiveExpirationSeconds() {
        assertThrows(IllegalStateException.class, () -> new JwtService(VALID_SECRET, ISSUER, 0));
        assertThrows(IllegalStateException.class, () -> new JwtService(VALID_SECRET, ISSUER, -10));
    }

    @Test
    void issuesHs256TokenWithRequiredClaimsAndNoTenantOrRole() {
        JwtService jwtService = new JwtService(VALID_SECRET, ISSUER, 1800);
        UUID userId = UUID.randomUUID();

        String token = jwtService.issueToken(userId);
        DecodedJWT decoded = JWT.decode(token);

        assertEquals("HS256", decoded.getAlgorithm());
        assertEquals(ISSUER, decoded.getIssuer());
        assertEquals(userId.toString(), decoded.getSubject());
        assertNotNull(decoded.getId());
        assertNotNull(decoded.getIssuedAtAsInstant());
        assertEquals(
                Duration.ofSeconds(1800),
                Duration.between(decoded.getIssuedAtAsInstant(), decoded.getExpiresAtAsInstant()));
        assertTrue(decoded.getClaim("tenantId").isMissing());
        assertTrue(decoded.getClaim("role").isMissing());

        assertEquals(userId, jwtService.verifyAndExtractUserId(token));
    }

    @Test
    void rejectsTokenSignedWithDifferentSecretOrIssuer() {
        JwtService issuerA = new JwtService(VALID_SECRET, ISSUER, 1800);
        JwtService otherSecret = new JwtService("fedcba9876543210fedcba9876543210", ISSUER, 1800);
        JwtService otherIssuer = new JwtService(VALID_SECRET, "other-issuer", 1800);

        String token = issuerA.issueToken(UUID.randomUUID());

        assertThrows(JWTVerificationException.class, () -> otherSecret.verifyAndExtractUserId(token));
        assertThrows(JWTVerificationException.class, () -> otherIssuer.verifyAndExtractUserId(token));
        assertThrows(JWTVerificationException.class, () -> issuerA.verifyAndExtractUserId(token + "tampered"));
    }
}
