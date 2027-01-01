package com.tenantguard.unit;

import com.tenantguard.auth.AuthService;
import com.tenantguard.auth.UserEntity;
import com.tenantguard.auth.UserRepository;
import com.tenantguard.auth.dto.LoginRequest;
import com.tenantguard.auth.dto.LoginResponse;
import com.tenantguard.auth.dto.RegisterRequest;
import com.tenantguard.auth.dto.RegisterResponse;
import com.tenantguard.common.ApiException;
import com.tenantguard.security.JwtService;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

class AuthServiceTest {

    private static final String VALID_SECRET = "0123456789abcdef0123456789abcdef";

    private UserRepository userRepository;
    private PasswordEncoder passwordEncoder;
    private JwtService jwtService;
    private AuthService authService;

    @BeforeEach
    void setUp() {
        userRepository = mock(UserRepository.class);
        passwordEncoder = spy(new BCryptPasswordEncoder(4));
        jwtService = new JwtService(VALID_SECRET, "tenant-guard-api", 1800);
        authService = new AuthService(userRepository, passwordEncoder, jwtService);
    }

    @Test
    void registerNormalizesEmailHashesPasswordAndReturnsIdAndEmailOnly() {
        when(userRepository.existsByEmail("alice@example.com")).thenReturn(false);
        when(userRepository.save(any(UserEntity.class))).thenAnswer(inv -> inv.getArgument(0));

        RegisterResponse response = authService.register(new RegisterRequest("  Alice@Example.COM ", "StrongPass123!"));

        ArgumentCaptor<UserEntity> captor = ArgumentCaptor.forClass(UserEntity.class);
        verify(userRepository).save(captor.capture());
        UserEntity saved = captor.getValue();

        assertEquals("alice@example.com", saved.getEmail());
        assertNotEquals("StrongPass123!", saved.getPasswordHash());
        assertTrue(passwordEncoder.matches("StrongPass123!", saved.getPasswordHash()));
        assertEquals(saved.getId(), response.id());
        assertEquals("alice@example.com", response.email());
    }

    @Test
    void registerDuplicateEmailThrows409Conflict() {
        when(userRepository.existsByEmail("alice@example.com")).thenReturn(true);

        ApiException ex = assertThrows(
                ApiException.class,
                () -> authService.register(new RegisterRequest("ALICE@example.com", "StrongPass123!")));

        assertEquals(HttpStatus.CONFLICT, ex.getStatus());
        verify(userRepository, never()).save(any());
    }

    @Test
    void registerRejectsMultiBytePasswordExceeding72Utf8Bytes() {
        String longUtf8Password = "😀".repeat(20); // 20 chars, 80 UTF-8 bytes

        ApiException ex = assertThrows(
                ApiException.class,
                () -> authService.register(new RegisterRequest("alice@example.com", longUtf8Password)));

        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
        verify(userRepository, never()).save(any());
    }

    @Test
    void loginWithValidCredentialsReturnsAccessTokenAndExpiry() {
        UserEntity user = new UserEntity("alice@example.com", passwordEncoder.encode("StrongPass123!"));
        when(userRepository.findByEmail("alice@example.com")).thenReturn(Optional.of(user));

        LoginResponse response = authService.login(new LoginRequest("  ALICE@Example.com ", "StrongPass123!"));

        assertNotNull(response.accessToken());
        assertEquals(1800, response.expiresInSeconds());
        assertEquals(user.getId(), jwtService.verifyAndExtractUserId(response.accessToken()));
    }

    @Test
    void loginWrongPasswordAndUnknownEmailReturnIdentical401AndRunDummyCheck() {
        UserEntity user = new UserEntity("alice@example.com", passwordEncoder.encode("StrongPass123!"));
        when(userRepository.findByEmail("alice@example.com")).thenReturn(Optional.of(user));
        when(userRepository.findByEmail("nobody@example.com")).thenReturn(Optional.empty());

        ApiException wrongPass = assertThrows(
                ApiException.class,
                () -> authService.login(new LoginRequest("alice@example.com", "WrongPassword123!")));

        ApiException unknownEmail = assertThrows(
                ApiException.class,
                () -> authService.login(new LoginRequest("nobody@example.com", "WrongPassword123!")));

        assertEquals(HttpStatus.UNAUTHORIZED, wrongPass.getStatus());
        assertEquals(HttpStatus.UNAUTHORIZED, unknownEmail.getStatus());
        assertEquals(wrongPass.getMessage(), unknownEmail.getMessage());

        // Both attempts must have executed passwordEncoder.matches (anti-timing-enumeration)
        verify(passwordEncoder, times(2)).matches(eq("WrongPassword123!"), anyString());
    }
}
