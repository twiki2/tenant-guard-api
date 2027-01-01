package com.tenantguard.security;

import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTVerifier;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class JwtService {

    private final Algorithm algorithm;
    private final JWTVerifier verifier;
    private final String issuer;
    private final long expirationSeconds;

    public JwtService(
            @Value("${app.jwt.secret}") String secret,
            @Value("${app.jwt.issuer}") String issuer,
            @Value("${app.jwt.expiration-seconds}") long expirationSeconds) {
        if (secret == null) {
            throw new IllegalStateException("JWT secret must not be null and must be at least 32 UTF-8 bytes");
        }
        byte[] secretBytes = secret.getBytes(StandardCharsets.UTF_8);
        if (secretBytes.length < 32) {
            throw new IllegalStateException("JWT secret must be at least 32 UTF-8 bytes");
        }
        if (expirationSeconds <= 0) {
            throw new IllegalStateException("JWT expirationSeconds must be positive");
        }

        this.algorithm = Algorithm.HMAC256(secretBytes);
        this.verifier = JWT.require(this.algorithm)
                .withIssuer(issuer)
                .withClaimPresence("sub")
                .build();
        this.issuer = issuer;
        this.expirationSeconds = expirationSeconds;
    }

    public String issueToken(UUID userId) {
        Instant now = Instant.now();
        return JWT.create()
                .withIssuer(issuer)
                .withSubject(userId.toString())
                .withIssuedAt(now)
                .withExpiresAt(now.plusSeconds(expirationSeconds))
                .withJWTId(UUID.randomUUID().toString())
                .sign(algorithm);
    }

    public UUID verifyAndExtractUserId(String token) {
        DecodedJWT decoded = verifier.verify(token);
        return UUID.fromString(decoded.getSubject());
    }

    public long getExpirationSeconds() {
        return expirationSeconds;
    }
}
