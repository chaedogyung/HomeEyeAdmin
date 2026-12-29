package com.homeeyeadmin.controller;

import com.homeeyeadmin.security.AdminSecurityFilter;
import com.homeeyeadmin.security.AdminSessionHardening;
import com.homeeyeadmin.security.AdminSessionKeys;
import com.homeeyeadmin.service.AdminDataApiClient;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * HomeEyeAdmin 통합 관리자 BFF REST 컨트롤러입니다.
 * - 모든 내부 데이터 호출은 서버 세션의 JWT와 내부 공유 시크릿을 통해 HomeEyeData(:8081)로 중계됩니다.
 * - 브라우저 JS에는 JWT/Refresh Token이 절대 노출되지 않습니다.
 */
@RestController
@RequestMapping("/admin/api")
@RequiredArgsConstructor
public class AdminBffController {

    private final AdminDataApiClient dataApiClient;
    private final ObjectMapper objectMapper = new ObjectMapper();

    @PostMapping("/login")
    public ResponseEntity<Map<String, Object>> login(@RequestBody Map<String, String> body,
                                                     HttpServletRequest request) {
        String email = body != null ? body.get("email") : null;
        String password = body != null ? body.get("password") : null;
        if (email == null || email.isBlank() || password == null || password.isBlank()) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(Map.of("message", "이메일과 비밀번호를 입력해 주세요."));
        }
        if (email.trim().length() > 100 || password.length() > 128) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(Map.of("message", "입력 길이 제한을 초과했습니다."));
        }

        String clientIp = AdminSecurityFilter.extractClientIp(request);
        Map<String, String> payload = new LinkedHashMap<>();
        payload.put("email", email.trim());
        payload.put("password", password);
        payload.put("deviceId", "admin-console");
        payload.put("clientIp", clientIp);

        AdminDataApiClient.ApiResult res = dataApiClient.postInternal("/api/admin/auth/login", payload);
        if (!res.isOk()) {
            String msg = extractMessage(res.body(), "관리자 로그인에 실패했습니다.");
            return ResponseEntity.status(res.statusCode()).body(Map.of("message", msg));
        }

        try {
            JsonNode json = objectMapper.readTree(res.body());
            String token = json.hasNonNull("token") ? json.get("token").asString("") : "";
            String refreshToken = json.hasNonNull("refreshToken") ? json.get("refreshToken").asString("") : "";
            String adminEmail = json.hasNonNull("email") ? json.get("email").asString("") : email.trim();
            String nickname = json.hasNonNull("nickname") ? json.get("nickname").asString("관리자") : "관리자";
            String role = json.hasNonNull("role") ? json.get("role").asString("") : "";

            if (token.isBlank() || !"ADMIN".equals(role)) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN)
                        .body(Map.of("message", "관리자(ADMIN) 권한 확인에 실패했습니다."));
            }

            // 세션 고정 공격(Session Fixation) 방어: 기존 세션 무효화 후 새 세션 발급
            HttpSession oldSession = request.getSession(false);
            if (oldSession != null) {
                oldSession.invalidate();
            }
            HttpSession newSession = request.getSession(true);
            newSession.setAttribute(AdminSessionKeys.JWT_TOKEN, token);
            newSession.setAttribute(AdminSessionKeys.REFRESH_TOKEN, refreshToken);
            newSession.setAttribute(AdminSessionKeys.ADMIN_EMAIL, adminEmail);
            newSession.setAttribute(AdminSessionKeys.ADMIN_NICKNAME, nickname);
            newSession.setAttribute(AdminSessionKeys.ADMIN_ROLE, role);
            newSession.setAttribute(AdminSessionKeys.LOGIN_AT, Instant.now().toString());
            // 세션 하이재킹 방어: UA 핑거프린트·절대 수명·신규 CSRF 토큰 바인딩
            AdminSessionHardening.bindAuthenticatedSession(newSession, request);

            return ResponseEntity.ok(Map.of(
                    "authenticated", true,
                    "email", adminEmail,
                    "nickname", nickname,
                    "role", role
            ));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.BAD_GATEWAY)
                    .body(Map.of("message", "로그인 응답 처리 중 오류가 발생했습니다."));
        }
    }

    @PostMapping("/logout")
    public ResponseEntity<Map<String, Object>> logout(HttpServletRequest request, HttpServletResponse response) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            String refreshToken = asSessionString(session, AdminSessionKeys.REFRESH_TOKEN);
            if (refreshToken != null && !refreshToken.isBlank()) {
                dataApiClient.callWithSession(session, "POST", "/api/auth/logout",
                        Map.of("refreshToken", refreshToken),
                        AdminSecurityFilter.extractClientIp(request));
            }
            session.invalidate();
        }
        AdminSessionHardening.expireSessionCookie(request, response);
        return ResponseEntity.ok(Map.of("message", "관리자 로그아웃이 완료되었습니다."));
    }

    @GetMapping("/me")
    public ResponseEntity<Map<String, Object>> me(HttpServletRequest request) {
        HttpSession session = requireAdminSession(request);
        if (session == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("authenticated", false));
        }
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("authenticated", true);
        info.put("email", asSessionString(session, AdminSessionKeys.ADMIN_EMAIL));
        info.put("nickname", asSessionString(session, AdminSessionKeys.ADMIN_NICKNAME));
        info.put("role", asSessionString(session, AdminSessionKeys.ADMIN_ROLE));
        info.put("loginAt", asSessionString(session, AdminSessionKeys.LOGIN_AT));
        return ResponseEntity.ok(info);
    }

    @GetMapping("/dashboard")
    public ResponseEntity<String> dashboard(HttpServletRequest request) {
        return proxy(request, "GET", "/api/admin/dashboard", null);
    }

    @GetMapping("/users")
    public ResponseEntity<String> users(@RequestParam(required = false) String keyword,
                                        @RequestParam(required = false) String role,
                                        @RequestParam(required = false) String provider,
                                        HttpServletRequest request) {
        String q = buildQuery(Map.of(
                "keyword", nonNull(keyword),
                "role", nonNull(role),
                "provider", nonNull(provider)
        ));
        return proxy(request, "GET", "/api/admin/users" + q, null);
    }

    @GetMapping("/users/{userId}")
    public ResponseEntity<String> userDetail(@PathVariable String userId, HttpServletRequest request) {
        return proxy(request, "GET", "/api/admin/users/" + encodePath(userId), null);
    }

    @PutMapping("/users/{userId}/role")
    public ResponseEntity<String> updateUserRole(@PathVariable String userId,
                                                 @RequestBody Map<String, String> body,
                                                 HttpServletRequest request) {
        return proxy(request, "PUT", "/api/admin/users/" + encodePath(userId) + "/role", body);
    }

    @PostMapping("/users/{userId}/force-logout")
    public ResponseEntity<String> forceLogoutUser(@PathVariable String userId, HttpServletRequest request) {
        return proxy(request, "POST", "/api/admin/users/" + encodePath(userId) + "/force-logout", Map.of());
    }

    @GetMapping("/devices")
    public ResponseEntity<String> devices(@RequestParam(required = false) String keyword,
                                          @RequestParam(required = false) String role,
                                          HttpServletRequest request) {
        String q = buildQuery(Map.of("keyword", nonNull(keyword), "role", nonNull(role)));
        return proxy(request, "GET", "/api/admin/devices" + q, null);
    }

    @DeleteMapping("/devices/{devicePk}")
    public ResponseEntity<String> deleteDevice(@PathVariable String devicePk, HttpServletRequest request) {
        return proxy(request, "DELETE", "/api/admin/devices/" + encodePath(devicePk), null);
    }

    @GetMapping("/logs")
    public ResponseEntity<String> accessLogs(@RequestParam(required = false) String keyword,
                                             @RequestParam(required = false) String eventType,
                                             HttpServletRequest request) {
        String q = buildQuery(Map.of("keyword", nonNull(keyword), "eventType", nonNull(eventType)));
        return proxy(request, "GET", "/api/admin/logs" + q, null);
    }

    @GetMapping("/sessions")
    public ResponseEntity<String> sessions(@RequestParam(required = false) String keyword,
                                           @RequestParam(defaultValue = "false") boolean activeOnly,
                                           HttpServletRequest request) {
        String q = buildQuery(Map.of("keyword", nonNull(keyword), "activeOnly", String.valueOf(activeOnly)));
        return proxy(request, "GET", "/api/admin/sessions" + q, null);
    }

    @PostMapping("/sessions/{sessionId}/revoke")
    public ResponseEntity<String> revokeSession(@PathVariable String sessionId, HttpServletRequest request) {
        return proxy(request, "POST", "/api/admin/sessions/" + encodePath(sessionId) + "/revoke", Map.of());
    }

    @GetMapping("/tickets")
    public ResponseEntity<String> tickets(@RequestParam(required = false) String keyword,
                                          @RequestParam(required = false) String category,
                                          @RequestParam(required = false) String status,
                                          @RequestParam(required = false) String priority,
                                          HttpServletRequest request) {
        String q = buildQuery(Map.of(
                "keyword", nonNull(keyword),
                "category", nonNull(category),
                "status", nonNull(status),
                "priority", nonNull(priority)
        ));
        return proxy(request, "GET", "/api/admin/tickets" + q, null);
    }

    @GetMapping("/tickets/{ticketId}")
    public ResponseEntity<String> ticketDetail(@PathVariable String ticketId, HttpServletRequest request) {
        return proxy(request, "GET", "/api/admin/tickets/" + encodePath(ticketId), null);
    }

    @PostMapping("/tickets")
    public ResponseEntity<String> createTicket(@RequestBody Map<String, String> body, HttpServletRequest request) {
        return proxy(request, "POST", "/api/admin/tickets", body);
    }

    @PutMapping("/tickets/{ticketId}/reply")
    public ResponseEntity<String> replyTicket(@PathVariable String ticketId,
                                              @RequestBody Map<String, String> body,
                                              HttpServletRequest request) {
        return proxy(request, "PUT", "/api/admin/tickets/" + encodePath(ticketId) + "/reply", body);
    }

    @DeleteMapping("/tickets/{ticketId}")
    public ResponseEntity<String> deleteTicket(@PathVariable String ticketId, HttpServletRequest request) {
        return proxy(request, "DELETE", "/api/admin/tickets/" + encodePath(ticketId), null);
    }

    @GetMapping("/notices")
    public ResponseEntity<String> notices(HttpServletRequest request) {
        return proxy(request, "GET", "/api/admin/notices", null);
    }

    @PostMapping("/notices")
    public ResponseEntity<String> createNotice(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        return proxy(request, "POST", "/api/admin/notices", body);
    }

    @PutMapping("/notices/{noticeId}")
    public ResponseEntity<String> updateNotice(@PathVariable String noticeId,
                                               @RequestBody Map<String, Object> body,
                                               HttpServletRequest request) {
        return proxy(request, "PUT", "/api/admin/notices/" + encodePath(noticeId), body);
    }

    @DeleteMapping("/notices/{noticeId}")
    public ResponseEntity<String> deleteNotice(@PathVariable String noticeId, HttpServletRequest request) {
        return proxy(request, "DELETE", "/api/admin/notices/" + encodePath(noticeId), null);
    }

    @GetMapping("/audit-logs")
    public ResponseEntity<String> auditLogs(HttpServletRequest request) {
        return proxy(request, "GET", "/api/admin/audit-logs", null);
    }

    @GetMapping("/system/status")
    public ResponseEntity<Map<String, Object>> systemStatus(HttpServletRequest request) {
        HttpSession session = requireAdminSession(request);
        if (session == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("message", "관리자 로그인이 필요합니다."));
        }
        Map<String, Object> status = new LinkedHashMap<>();
        status.put("adminService", "HomeEyeAdmin (Port 8082)");
        status.put("dataServerHealthy", dataApiClient.isDataServerReachable());
        status.put("serverTime", Instant.now().toString());
        status.put("securityPolicies", List.of(
                Map.of("name", "BFF 세션 토큰 은닉", "status", "ACTIVE", "detail", "JWT·Refresh Token은 HttpOnly 서버 세션에만 보관, 브라우저 미노출"),
                Map.of("name", "이중 관리자 인증", "status", "ACTIVE", "detail", "내부 공유 시크릿(상수 시간 비교) + 매 요청 DB Role.ADMIN 재검증"),
                Map.of("name", "세션·쿠키 하이재킹 방어", "status", "ACTIVE", "detail", "UA 핑거프린트 바인딩, 절대 수명(8h), 쿠키명 격리(HOMEEYE_ADMIN_SID), SameSite=Strict, URL 세션 추적 차단"),
                Map.of("name", "이중 CSRF 방어", "status", "ACTIVE", "detail", "Same-Origin(Origin/Referer/Sec-Fetch-Site) + 세션별 256비트 Synchronizer CSRF 토큰(X-Admin-CSRF-Token)"),
                Map.of("name", "다계층 XSS 방어", "status", "ACTIVE", "detail", "XssFilter(쿼리·JSON) + XssDecode + 프론트 DOM textContent 강제"),
                Map.of("name", "로그인 브루트포스 방어", "status", "ACTIVE", "detail", "IP별 분당 10회 Rate Limit + 5회 연속 실패 시 15분 계정/IP 자동 잠금 + 세션 고정 방어"),
                Map.of("name", "강력한 비밀번호 정책", "status", "ACTIVE", "detail", "8자 이상 + 3종 이상 문자 조합 강제, 초기/단순·유출 취약 비밀번호 블랙리스트 차단"),
                Map.of("name", "자동 스캐너·봇 탐색 차단", "status", "ACTIVE", "detail", "Shodan/Masscan/Nikto/Sqlmap 봇 및 .env/.git/rtsp/onvif/cgi-bin 취약 경로 즉시 403 차단"),
                Map.of("name", "CSPRNG 불투명 ID", "status", "ACTIVE", "detail", "전 테이블 128비트 SecureRandom CHAR(36) PK(usr_/dev_/log_/rtk_/tkt_/ntc_/aud_)"),
                Map.of("name", "브라우저 보안 헤더", "status", "ACTIVE", "detail", "CSP, X-Frame-Options: DENY, COOP, Permissions-Policy, Cache-Control: no-store"),
                Map.of("name", "관리자 행위 감사 로그", "status", "ACTIVE", "detail", "권한 변경·강제 로그아웃·기기 삭제·민원 처리·공지 변경 전 건 DB 기록")
        ));
        return ResponseEntity.ok(status);
    }

    private ResponseEntity<String> proxy(HttpServletRequest request, String method, String path, Object payload) {
        HttpSession session = requireAdminSession(request);
        if (session == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body("{\"message\":\"관리자 로그인이 필요합니다.\"}");
        }
        String clientIp = AdminSecurityFilter.extractClientIp(request);
        AdminDataApiClient.ApiResult res = dataApiClient.callWithSession(session, method, path, payload, clientIp);
        if (res.statusCode() == 401) {
            session.invalidate();
        }
        return ResponseEntity.status(res.statusCode())
                .contentType(MediaType.APPLICATION_JSON)
                .body(res.body().isBlank() ? "{}" : res.body());
    }

    private HttpSession requireAdminSession(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session == null) return null;
        String token = asSessionString(session, AdminSessionKeys.JWT_TOKEN);
        String role = asSessionString(session, AdminSessionKeys.ADMIN_ROLE);
        if (token == null || token.isBlank() || !"ADMIN".equals(role)) {
            return null;
        }
        return session;
    }

    private String extractMessage(String body, String fallback) {
        try {
            if (body != null && !body.isBlank()) {
                JsonNode node = objectMapper.readTree(body);
                if (node.hasNonNull("message")) {
                    return node.get("message").asString(fallback);
                }
            }
        } catch (Exception ignored) {
        }
        return fallback;
    }

    private static String buildQuery(Map<String, String> params) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : params.entrySet()) {
            if (e.getValue() != null && !e.getValue().isBlank()) {
                sb.append(sb.isEmpty() ? "?" : "&");
                sb.append(URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8))
                        .append("=")
                        .append(URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8));
            }
        }
        return sb.toString();
    }

    private static String encodePath(String segment) {
        return URLEncoder.encode(segment == null ? "" : segment, StandardCharsets.UTF_8);
    }

    private static String nonNull(String s) {
        return s == null ? "" : s.trim();
    }

    private static String asSessionString(HttpSession session, String key) {
        Object val = session.getAttribute(key);
        return val instanceof String s ? s : null;
    }
}//
