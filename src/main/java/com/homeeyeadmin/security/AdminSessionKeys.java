package com.homeeyeadmin.security;

/**
 * HomeEyeAdmin BFF 서버 세션(HttpSession) 전용 속성 키 상수입니다.
 * JWT 액세스 토큰과 리프레시 토큰은 브라우저로 절대 내려보내지 않고 서버 세션에만 보관합니다.
 */
public final class AdminSessionKeys {

    private AdminSessionKeys() {
    }

    public static final String JWT_TOKEN = "HOMEEYE_ADMIN_JWT";
    public static final String REFRESH_TOKEN = "HOMEEYE_ADMIN_REFRESH";
    public static final String ADMIN_EMAIL = "HOMEEYE_ADMIN_EMAIL";
    public static final String ADMIN_NICKNAME = "HOMEEYE_ADMIN_NICKNAME";
    public static final String ADMIN_ROLE = "HOMEEYE_ADMIN_ROLE";
    public static final String LOGIN_AT = "HOMEEYE_ADMIN_LOGIN_AT";
    public static final String CSRF_TOKEN = "HOMEEYE_ADMIN_CSRF_TOKEN";
    public static final String UA_FINGERPRINT = "HOMEEYE_ADMIN_UA_HASH";
    public static final String CREATED_EPOCH_MS = "HOMEEYE_ADMIN_CREATED_MS";
}
