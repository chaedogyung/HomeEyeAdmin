package com.homeeyeadmin.controller;

import com.homeeyeadmin.security.AdminSessionHardening;
import com.homeeyeadmin.security.AdminSessionKeys;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * HomeEyeAdmin 화면 라우팅 컨트롤러입니다.
 * 인증되지 않은 관리자는 항상 /admin/login 으로 리다이렉트하며, 모든 화면에 세션별 CSRF 토큰을 주입합니다.
 */
@Controller
public class AdminController {

    @GetMapping("/")
    public String index(HttpServletRequest request, Model model) {
        HttpSession session = request.getSession(false);
        if (!isAdminAuthenticated(session)) {
            return "redirect:/admin/login";
        }
        model.addAttribute("adminEmail", session.getAttribute(AdminSessionKeys.ADMIN_EMAIL));
        model.addAttribute("adminNickname", session.getAttribute(AdminSessionKeys.ADMIN_NICKNAME));
        model.addAttribute("csrfToken", AdminSessionHardening.ensureCsrfToken(session));
        return "index";
    }

    @GetMapping("/admin/login")
    public String loginPage(HttpServletRequest request, Model model) {
        HttpSession session = request.getSession(false);
        if (isAdminAuthenticated(session)) {
            return "redirect:/";
        }
        HttpSession loginSession = request.getSession(true);
        model.addAttribute("csrfToken", AdminSessionHardening.ensureCsrfToken(loginSession));
        return "login";
    }

    private boolean isAdminAuthenticated(HttpSession session) {
        if (session == null) return false;
        Object token = session.getAttribute(AdminSessionKeys.JWT_TOKEN);
        Object role = session.getAttribute(AdminSessionKeys.ADMIN_ROLE);
        return token instanceof String t && !t.isBlank() && "ADMIN".equals(role);
    }
}
