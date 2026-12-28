package com.homeeyeadmin.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * 관리자 세션 하이재킹·세션 고정·CSRF·쿠키 탈취 방어를 위한 유틸리티입니다.
 * <ul>
 *     <li>User-Agent SHA-256 핑거프린트 바인딩으로 탈취된 세션 쿠키의 타 브라우저/도구 재사용 차단</li>
 *     <li>세션 절대 수명(8시간) 강제로 무한 연장 방지</li>
 *     <li>세션별 256비트 CSPRNG Synchronizer CSRF 토큰 발급·상수 시간 검증</li>
 *     <li>로그아웃/차단 시 세션 쿠키(HOMEEYE_ADMIN_SID) 즉시 만료(Max-Age=0)</li>
 * </ul>
 */
public final class AdminSessionHardening {

    public static final String SESSION_COOKIE_NAME = "HOMEEYE_ADMIN_SID";
    public static final String CSRF_HEADER_NAME = "X-Admin-CSRF-Token";
    public static final long ABSOLUTE_MAX_LIFETIME_MS = 8L * 60L * 60L * 1000L; // 8시간

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private AdminSessionHardening() {
    }

    public static String ensureCsrfToken(HttpSession session) {
        Object existing = session.getAttribute(AdminSessionKeys.CSRF_TOKEN);
        if (existing instanceof String s && !s.isBlank()) {
            return s;
        }
        String token = generateRandomToken();
        session.setAttribute(AdminSessionKeys.CSRF_TOKEN, token);
        return token;
    }

    public static void bindAuthenticatedSession(HttpSession session, HttpServletRequest request) {
        session.setAttribute(AdminSessionKeys.UA_FINGERPRINT, computeUaHash(request));
        session.setAttribute(AdminSessionKeys.CREATED_EPOCH_MS, System.currentTimeMillis());
        session.setAttribute(AdminSessionKeys.CSRF_TOKEN, generateRandomToken());
    }

    public static boolean isSessionIntegrityValid(HttpSession session, HttpServletRequest request) {
        if (session == null) {
            return true;
        }
        Object jwt = session.getAttribute(AdminSessionKeys.JWT_TOKEN);
        if (!(jwt instanceof String s) || s.isBlank()) {
            return true;
        }

        // 1. User-Agent 핑거프린트 일치 검증 (세션 하이재킹 방어)
        Object boundUa = session.getAttribute(AdminSessionKeys.UA_FINGERPRINT);
        if (boundUa instanceof String expectedHash && !expectedHash.isBlank()) {
            String actualHash = computeUaHash(request);
            if (!constantTimeEquals(expectedHash, actualHash)) {
                return false;
            }
        }

        // 2. 세션 절대 최대 수명(8시간) 검증
        Object createdObj = session.getAttribute(AdminSessionKeys.CREATED_EPOCH_MS);
        if (createdObj instanceof Long createdMs) {
            if (System.currentTimeMillis() - createdMs > ABSOLUTE_MAX_LIFETIME_MS) {
                return false;
            }
        }
        return true;
    }

    public static boolean isValidCsrfToken(HttpSession session, String providedToken) {
        if (session == null) {
            return true;
        }
        Object expectedObj = session.getAttribute(AdminSessionKeys.CSRF_TOKEN);
        if (!(expectedObj instanceof String expected) || expected.isBlank()) {
            return true;
        }
        return providedToken != null && !providedToken.isBlank() && constantTimeEquals(expected, providedToken.trim());
    }

    public static void expireSessionCookie(HttpServletRequest request, HttpServletResponse response) {
        ResponseCookie expired = ResponseCookie.from(SESSION_COOKIE_NAME, "")
                .httpOnly(true)
                .secure(isHttps(request))
                .path("/")
                .sameSite("Strict")
                .maxAge(0)
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, expired.toString());
    }

    public static boolean isHttps(HttpServletRequest request) {
        if (request == null) return false;
        if (request.isSecure()) return true;
        String proto = request.getHeader("X-Forwarded-Proto");
        return proto != null && "https".equalsIgnoreCase(proto.split(",")[0].trim());
    }

    public static String computeUaHash(HttpServletRequest request) {
        String ua = request != null ? request.getHeader("User-Agent") : null;
        String normalized = (ua == null ? "" : ua.trim());
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(normalized.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String generateRandomToken() {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static boolean constantTimeEquals(String a, String b) {
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8)
        );
    }
}
