package com.tenantguard.unit;

import com.tenantguard.config.GlobalExceptionHandler;
import java.net.URI;
import org.junit.jupiter.api.Test;
import org.springframework.http.ProblemDetail;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.junit.jupiter.api.Assertions.*;

public class GlobalExceptionHandlerTest {

    @Test
    void unexpectedExceptionReturns500WithRequestIdAndNoInternalLeak() {
        GlobalExceptionHandler handler = new GlobalExceptionHandler();
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/alerts");
        RuntimeException ex = new RuntimeException("ERROR: relation \"users\" does not exist");

        ProblemDetail problem = handler.handleUnexpected(ex, request);

        assertEquals(500, problem.getStatus());
        assertEquals("Internal Server Error", problem.getTitle());
        assertEquals(URI.create("about:blank"), problem.getType());
        assertEquals(URI.create("/api/v1/alerts"), problem.getInstance());
        assertEquals("Internal server error", problem.getDetail());
        assertFalse(problem.getDetail().contains("users"));
        assertNotNull(problem.getProperties());
        assertNotNull(problem.getProperties().get("requestId"));
    }
}

