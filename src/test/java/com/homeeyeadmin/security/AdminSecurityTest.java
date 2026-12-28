package com.homeeyeadmin.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
class AdminSecurityTest {

    @Autowired
    private CryptoUtil cryptoUtil;

    @Autowired
    private AdminSecurityFilter adminSecurityFilter;

    @BeforeEach
    void setUp() {
        adminSecurityFilter.resetRateLimits();
    }

    @Test
    @DisplayName("XssDecode: 스크립트·이중 인코딩·이벤트 핸들러 제거 및 정상 한글 보존")
    void xssDecodeStripsMaliciousPayloads() {
        assertEquals("안녕하세요", XssDecode.cleanXss("<script>alert(1)</script>안녕하세요"));
        assertEquals("문의", XssDecode.cleanXss("&lt;img src=x onerror=alert(1)&gt;문의"));
        assertEquals("테스트", XssDecode.cleanXss("%3Cscript%3Ealert(1)%3C/script%3E테스트"));
        assertEquals("거실 CCTV (1번)", XssDecode.cleanXss("거실 CCTV (1번)"));
    }

    @Test
    @DisplayName("CryptoUtil: AES-256-GCM 암호화/복호화 및 변조 탐지")
    void cryptoUtilRoundTripAndTamperDetection() {
        String plain = "usr_0123456789abcdef0123456789abcdef";
        String enc = cryptoUtil.encrypt(plain);
        assertNotEquals(plain, enc);
        assertEquals(plain, cryptoUtil.decrypt(enc));

        String tampered = enc.substring(0, enc.length() - 2) + (enc.endsWith("AA") ? "BB" : "AA");
        assertTrue(cryptoUtil.tryDecrypt(tampered).isEmpty());
    }

    @Test
    @DisplayName("AdminSecurityFilter: cross-site 및 타 출처 Origin POST 요청 403 차단")
    void adminSecurityFilterBlocksCsrf() throws Exception {
        MockHttpServletRequest crossSiteReq = new MockHttpServletRequest("POST", "/admin/api/users/usr_1/force-logout");
        crossSiteReq.addHeader("Host", "localhost:8082");
        crossSiteReq.addHeader("Sec-Fetch-Site", "cross-site");
        MockHttpServletResponse crossSiteRes = new MockHttpServletResponse();
        adminSecurityFilter.doFilter(crossSiteReq, crossSiteRes, new MockFilterChain());
        assertEquals(403, crossSiteRes.getStatus());

        MockHttpServletRequest evilOriginReq = new MockHttpServletRequest("DELETE", "/admin/api/devices/dev_1");
        evilOriginReq.addHeader("Host", "localhost:8082");
        evilOriginReq.addHeader("Origin", "https://evil.example.com");
        MockHttpServletResponse evilOriginRes = new MockHttpServletResponse();
        adminSecurityFilter.doFilter(evilOriginReq, evilOriginRes, new MockFilterChain());
        assertEquals(403, evilOriginRes.getStatus());
    }

    @Test
    @DisplayName("AdminSecurityFilter: 동일 출처 요청 허용 + 보안 헤더 및 캐시 금지 헤더 적용")
    void adminSecurityFilterSetsSecurityHeaders() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/admin/api/tickets");
        req.setScheme("http");
        req.addHeader("Host", "localhost:8082");
        req.addHeader("Origin", "http://localhost:8082");
        MockHttpServletResponse res = new MockHttpServletResponse();

        adminSecurityFilter.doFilter(req, res, new MockFilterChain());

        assertEquals(200, res.getStatus());
        assertEquals("nosniff", res.getHeader("X-Content-Type-Options"));
        assertEquals("same-origin", res.getHeader("Cross-Origin-Opener-Policy"));
        assertNotNull(res.getHeader("Content-Security-Policy"));
        assertTrue(res.getHeader("Cache-Control").contains("no-store"));
    }

    @Test
    @DisplayName("AdminSecurityFilter: 관리자 로그인 브루트포스(분당 10회 초과) 429 차단")
    void adminSecurityFilterRateLimitsLogin() throws Exception {
        for (int i = 0; i < 10; i++) {
            MockHttpServletRequest req = new MockHttpServletRequest("POST", "/admin/api/login");
            req.setRemoteAddr("10.0.0.50");
            req.addHeader("Host", "localhost:8082");
            req.addHeader("Origin", "http://localhost:8082");
            MockHttpServletResponse res = new MockHttpServletResponse();
            adminSecurityFilter.doFilter(req, res, new MockFilterChain());
            assertEquals(200, res.getStatus());
        }

        MockHttpServletRequest blockedReq = new MockHttpServletRequest("POST", "/admin/api/login");
        blockedReq.setRemoteAddr("10.0.0.50");
        blockedReq.addHeader("Host", "localhost:8082");
        blockedReq.addHeader("Origin", "http://localhost:8082");
        MockHttpServletResponse blockedRes = new MockHttpServletResponse();
        adminSecurityFilter.doFilter(blockedReq, blockedRes, new MockFilterChain());
        assertEquals(429, blockedRes.getStatus());
    }

    @Test
    @DisplayName("세션 하이재킹 방어: 탈취된 세션을 다른 User-Agent로 재사용 시 즉시 무효화 및 401 차단 + 쿠키 만료")
    void sessionHijackingBlockedOnUaMismatch() throws Exception {
        MockHttpServletRequest loginReq = new MockHttpServletRequest("POST", "/admin/api/login");
        loginReq.addHeader("User-Agent", "Mozilla/5.0 Chrome/130 AdminBrowser");
        var session = loginReq.getSession(true);
        session.setAttribute(AdminSessionKeys.JWT_TOKEN, "valid-jwt");
        session.setAttribute(AdminSessionKeys.ADMIN_ROLE, "ADMIN");
        AdminSessionHardening.bindAuthenticatedSession(session, loginReq);

        // 공격자가 탈취한 세션을 다른 User-Agent(curl 등)로 재사용
        MockHttpServletRequest hijackReq = new MockHttpServletRequest("GET", "/admin/api/dashboard");
        hijackReq.setSession(session);
        hijackReq.addHeader("User-Agent", "curl/8.4.0 Attacker");
        MockHttpServletResponse hijackRes = new MockHttpServletResponse();

        adminSecurityFilter.doFilter(hijackReq, hijackRes, new MockFilterChain());

        assertEquals(401, hijackRes.getStatus());
        String setCookie = hijackRes.getHeader("Set-Cookie");
        assertNotNull(setCookie);
        assertTrue(setCookie.contains("HOMEEYE_ADMIN_SID="));
        assertTrue(setCookie.contains("Max-Age=0"));
    }

    @Test
    @DisplayName("Synchronizer CSRF 토큰 방어: 토큰 누락/위조 시 403 차단, 정상 토큰 시 200 허용")
    void synchronizerCsrfTokenEnforcedOnAdminApi() throws Exception {
        MockHttpServletRequest baseReq = new MockHttpServletRequest("GET", "/");
        baseReq.addHeader("User-Agent", "Mozilla/5.0 AdminBrowser");
        var session = baseReq.getSession(true);
        session.setAttribute(AdminSessionKeys.JWT_TOKEN, "valid-jwt");
        session.setAttribute(AdminSessionKeys.ADMIN_ROLE, "ADMIN");
        AdminSessionHardening.bindAuthenticatedSession(session, baseReq);
        String validCsrf = AdminSessionHardening.ensureCsrfToken(session);

        // 토큰 누락 -> 403
        MockHttpServletRequest noTokenReq = new MockHttpServletRequest("POST", "/admin/api/notices");
        noTokenReq.setSession(session);
        noTokenReq.addHeader("User-Agent", "Mozilla/5.0 AdminBrowser");
        noTokenReq.addHeader("Host", "localhost:8082");
        noTokenReq.addHeader("Origin", "http://localhost:8082");
        MockHttpServletResponse noTokenRes = new MockHttpServletResponse();
        adminSecurityFilter.doFilter(noTokenReq, noTokenRes, new MockFilterChain());
        assertEquals(403, noTokenRes.getStatus());

        // 정상 토큰 -> 200 통과
        MockHttpServletRequest okReq = new MockHttpServletRequest("POST", "/admin/api/notices");
        okReq.setSession(session);
        okReq.addHeader("User-Agent", "Mozilla/5.0 AdminBrowser");
        okReq.addHeader("Host", "localhost:8082");
        okReq.addHeader("Origin", "http://localhost:8082");
        okReq.addHeader(AdminSessionHardening.CSRF_HEADER_NAME, validCsrf);
        MockHttpServletResponse okRes = new MockHttpServletResponse();
        adminSecurityFilter.doFilter(okReq, okRes, new MockFilterChain());
        assertEquals(200, okRes.getStatus());
    }

    @Test
    @DisplayName("세션 절대 수명(8시간) 초과 시 자동 무효화 검증")
    void sessionAbsoluteMaxLifetimeEnforced() {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/admin/api/dashboard");
        req.addHeader("User-Agent", "Mozilla/5.0 AdminBrowser");
        var session = req.getSession(true);
        session.setAttribute(AdminSessionKeys.JWT_TOKEN, "valid-jwt");
        AdminSessionHardening.bindAuthenticatedSession(session, req);

        assertTrue(AdminSessionHardening.isSessionIntegrityValid(session, req));

        // 생성 시각을 9시간 전으로 조작
        session.setAttribute(AdminSessionKeys.CREATED_EPOCH_MS,
                System.currentTimeMillis() - AdminSessionHardening.ABSOLUTE_MAX_LIFETIME_MS - 60_000L);
        assertFalse(AdminSessionHardening.isSessionIntegrityValid(session, req));
    }

    @Test
    @DisplayName("AdminSecurityFilter: 자동 스캐너(.git/config, Nikto 봇) 즉시 403 차단")
    void scannerBlockedOnAdmin() throws Exception {
        MockHttpServletRequest probeReq = new MockHttpServletRequest("GET", "/.git/config");
        MockHttpServletResponse probeRes = new MockHttpServletResponse();
        adminSecurityFilter.doFilter(probeReq, probeRes, new MockFilterChain());
        assertEquals(403, probeRes.getStatus());

        MockHttpServletRequest botReq = new MockHttpServletRequest("GET", "/admin/login");
        botReq.addHeader("User-Agent", "Nikto/2.1.6");
        MockHttpServletResponse botRes = new MockHttpServletResponse();
        adminSecurityFilter.doFilter(botReq, botRes, new MockFilterChain());
        assertEquals(403, botRes.getStatus());
    }
}
