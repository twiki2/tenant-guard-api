package com.tenantguard.auth.dto;

public record LoginResponse(String accessToken, long expiresInSeconds) {
}
