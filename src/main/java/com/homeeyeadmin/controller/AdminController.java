package com.homeeyeadmin.controller;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class AdminController {

    @GetMapping("/")
    public String index(Model model) {
        model.addAttribute("title", "HomeEye Admin");
        return "index";
    }
}
