package com.homeeyeadmin.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import jakarta.servlet.http.HttpSession;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URI;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;

/**
 * HomeEyeAdmin 다계층 보안 필터입니다 (HomeEye StreamSecurityFilter 기반 + 관리자 전용 강화).
 * <ol>
 *     <li>보안 헤더 적용: Permissions-Policy, COOP, X-Content-Type-Options, CSP</li>
 *     <li>민감 경로(/, /admin/**)에 Cache-Control: no-store 강제 (브라우저·프록시 캐시 차단)</li>
 *     <li>/admin/api/** 상태 변경 요청(POST/PUT/DELETE/PATCH)에 Sec-Fetch-Site 및 Origin/Referer 동일 출처 검증(CSRF 방어)</li>
 *     <li>POST /admin/api/login 에 IP별 분당 로그인 시도 횟수 제한(브루트포스 방어)</li>
 * </ol>
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class AdminSecurityFilter extends OncePerRequestFilter {

    private static final int MAX_LOGIN_ATTEMPTS_PER_MINUTE = 10;
    private static final long WINDOW_MS = 60_000L;

    private static final List<String> BLOCKED_SCANNER_PATHS = List.of(
            "/.env", "/.git", "/wp-admin", "/wp-login", "/phpmyadmin",
            "/actuator", "/rtsp", "/onvif", "/cgi-bin", "/boaform", "/shell", ".."
    );

    private static final List<String> BLOCKED_SCANNER_UAS = List.of(
            "sqlmap", "nikto", "nmap", "masscan", "zgrab", "shodan", "censys", "dirbuster", "gobuster"
    );

    private final ConcurrentHashMap<String, Deque<Long>> loginAttemptsByIp = new ConcurrentHashMap<>();

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String uri = request.getRequestURI();
        String method = request.getMethod();

        // 0. 자동 IP/CCTV 스캐너 봇 및 취약 경로 탐색 즉시 차단
        if (isScannerOrProbeRequest(uri, request.getHeader("User-Agent"))) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN, "Blocked automated scanner request");
            return;
        }

        // 1. 공통 브라우저 보안 헤더
        response.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
        response.setHeader("Cross-Origin-Opener-Policy", "same-origin");
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("Content-Security-Policy",
                "default-src 'self'; "
                        + "script-src 'self'; "
                        + "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com; "
                        + "font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com data:; "
                        + "img-src 'self' data:; "
                        + "connect-src 'self'; "
                        + "frame-ancestors 'none'; "
                        + "base-uri 'self'; "
                        + "form-action 'self'");

        // 2. 민감한 관리자 화면 및 API 응답 캐시 금지
        if (isSensitivePath(uri)) {
            response.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private, max-age=0");
            response.setHeader("Pragma", "no-cache");
            response.setHeader("Expires", "0");
        }

        // 3. 세션 하이재킹(User-Agent 핑거프린트 불일치) 및 절대 수명(8시간) 초과 검증
        HttpSession existingSession = request.getSession(false);
        if (existingSession != null && !AdminSessionHardening.isSessionIntegrityValid(existingSession, request)) {
            existingSession.invalidate();
            AdminSessionHardening.expireSessionCookie(request, response);
            if (uri != null && uri.startsWith("/admin/api/")) {
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response.setContentType("application/json; charset=UTF-8");
                response.getWriter().write("{\"message\":\"세션 보안 검증에 실패했습니다. 다시 로그인해 주세요.\"}");
            } else {
                response.sendRedirect("/admin/login");
            }
            return;
        }

        // 4. /admin/api/** 상태 변경 요청 동일 출처(Same-Origin) + Synchronizer CSRF 토큰 이중 검증
        if (uri != null && uri.startsWith("/admin/api/") && isStateChangingMethod(method)) {
            String secFetchSite = request.getHeader("Sec-Fetch-Site");
            if (secFetchSite != null && "cross-site".equalsIgnoreCase(secFetchSite.trim())) {
                response.sendError(HttpServletResponse.SC_FORBIDDEN, "Cross-site request blocked");
                return;
            }
            String origin = request.getHeader("Origin");
            String referer = request.getHeader("Referer");
            if (origin != null && !origin.isBlank()) {
                if (!isSameOrigin(origin, request)) {
                    response.sendError(HttpServletResponse.SC_FORBIDDEN, "Invalid request origin");
                    return;
                }
            } else if (referer != null && !referer.isBlank()) {
                if (!isSameOrigin(referer, request)) {
                    response.sendError(HttpServletResponse.SC_FORBIDDEN, "Invalid request referer");
                    return;
                }
            }

            if (existingSession != null) {
                String csrfHeader = request.getHeader(AdminSessionHardening.CSRF_HEADER_NAME);
                if (!AdminSessionHardening.isValidCsrfToken(existingSession, csrfHeader)) {
                    response.sendError(HttpServletResponse.SC_FORBIDDEN, "Invalid CSRF token");
                    return;
                }
            }
        }

        // 5. 관리자 로그인 브루트포스 방어 (IP별 1분당 최대 10회)
        if ("/admin/api/login".equals(uri) && "POST".equalsIgnoreCase(method)) {
            String ip = extractClientIp(request);
            if (!allowLoginAttempt(ip)) {
                response.setStatus(429);
                response.setContentType("application/json; charset=UTF-8");
                response.getWriter().write("{\"message\":\"로그인 시도가 너무 많습니다. 1분 후 다시 시도해 주세요.\"}");
                return;
            }
        }

        // 6. HTTPS(또는 X-Forwarded-Proto: https) 환경에서 Set-Cookie에 Secure 플래그 자동 보강
        HttpServletResponse targetResponse = AdminSessionHardening.isHttps(request)
                ? new SecureCookieResponseWrapper(response)
                : response;

        filterChain.doFilter(request, targetResponse);
    }

    private static class SecureCookieResponseWrapper extends HttpServletResponseWrapper {
        SecureCookieResponseWrapper(HttpServletResponse response) {
            super(response);
        }

        @Override
        public void addHeader(String name, String value) {
            super.addHeader(name, enforceSecureFlag(name, value));
        }

        @Override
        public void setHeader(String name, String value) {
            super.setHeader(name, enforceSecureFlag(name, value));
        }

        private String enforceSecureFlag(String name, String value) {
            if (HttpHeaders.SET_COOKIE.equalsIgnoreCase(name) && value != null
                    && !value.toLowerCase().contains("; secure")) {
                return value + "; Secure";
            }
            return value;
        }
    }

    private boolean allowLoginAttempt(String ip) {
        long now = System.currentTimeMillis();
        Deque<Long> deque = loginAttemptsByIp.computeIfAbsent(ip, k -> new ArrayDeque<>());
        synchronized (deque) {
            while (!deque.isEmpty() && now - deque.peekFirst() > WINDOW_MS) {
                deque.pollFirst();
            }
            if (deque.size() >= MAX_LOGIN_ATTEMPTS_PER_MINUTE) {
                return false;
            }
            deque.addLast(now);
            return true;
        }
    }

    public void resetRateLimits() {
        loginAttemptsByIp.clear();
    }

    public static boolean isScannerOrProbeRequest(String uri, String userAgent) {
        if (uri != null) {
            String lowerUri = uri.toLowerCase(Locale.ROOT);
            for (String blocked : BLOCKED_SCANNER_PATHS) {
                if (lowerUri.contains(blocked)) {
                    return true;
                }
            }
        }
        if (userAgent != null && !userAgent.isBlank()) {
            String lowerUa = userAgent.toLowerCase(Locale.ROOT);
            for (String bot : BLOCKED_SCANNER_UAS) {
                if (lowerUa.contains(bot)) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean isSensitivePath(String uri) {
        if (uri == null) return false;
        return uri.equals("/") || uri.startsWith("/admin");
    }

    private boolean isStateChangingMethod(String method) {
        if (method == null) return false;
        return !"GET".equalsIgnoreCase(method)
                && !"HEAD".equalsIgnoreCase(method)
                && !"OPTIONS".equalsIgnoreCase(method);
    }

    public static String extractClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        String realIp = request.getHeader("X-Real-IP");
        if (realIp != null && !realIp.isBlank()) {
            return realIp.trim();
        }
        return request.getRemoteAddr() != null ? request.getRemoteAddr() : "unknown";
    }

    public static boolean isSameOrigin(String originOrReferer, HttpServletRequest request) {
        try {
            URI sourceUri = URI.create(originOrReferer.trim());
            String sourceHost = sourceUri.getHost();
            if (sourceHost == null || sourceHost.isBlank()) {
                return false;
            }
            int sourcePort = normalizePort(sourceUri.getScheme(), sourceUri.getPort());

            String expectedHostHeader = request.getHeader("X-Forwarded-Host");
            if (expectedHostHeader == null || expectedHostHeader.isBlank()) {
                expectedHostHeader = request.getHeader("Host");
            }
            if (expectedHostHeader == null || expectedHostHeader.isBlank()) {
                return sourceHost.equalsIgnoreCase(request.getServerName());
            }

            String firstHost = expectedHostHeader.split(",")[0].trim();
            String expectedScheme = request.getHeader("X-Forwarded-Proto");
            if (expectedScheme == null || expectedScheme.isBlank()) {
                expectedScheme = request.getScheme();
            } else {
                expectedScheme = expectedScheme.split(",")[0].trim();
            }

            URI expectedUri = URI.create(expectedScheme + "://" + firstHost);
            String expectedHost = expectedUri.getHost();
            int expectedPort = normalizePort(expectedScheme, expectedUri.getPort());

            return expectedHost != null
                    && sourceHost.equalsIgnoreCase(expectedHost)
                    && sourcePort == expectedPort;
        } catch (Exception e) {
            return false;
        }
    }

    private static int normalizePort(String scheme, int port) {
        if (port > 0) return port;
        if ("https".equalsIgnoreCase(scheme) || "wss".equalsIgnoreCase(scheme)) {
            return 443;
        }
        return 80;
    }
}
