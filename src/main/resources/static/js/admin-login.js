(function () {
    'use strict';

    const form = document.getElementById('adminLoginForm');
    const errorBox = document.getElementById('loginError');
    const submitBtn = document.getElementById('btnLoginSubmit');

    function showError(msg) {
        errorBox.textContent = msg || '로그인에 실패했습니다.';
        errorBox.hidden = false;
    }

    form.addEventListener('submit', async function (e) {
        e.preventDefault();
        errorBox.hidden = true;
        const email = document.getElementById('email').value.trim();
        const password = document.getElementById('password').value;

        if (!email || !password) {
            showError('이메일과 비밀번호를 모두 입력해 주세요.');
            return;
        }

        submitBtn.disabled = true;
        submitBtn.textContent = '인증 확인 중...';

        try {
            const csrfMeta = document.querySelector('meta[name="admin-csrf-token"]');
            const csrfToken = csrfMeta ? csrfMeta.getAttribute('content') : '';
            const headers = { 'Content-Type': 'application/json' };
            if (csrfToken) {
                headers['X-Admin-CSRF-Token'] = csrfToken;
            }
            const res = await fetch('/admin/api/login', {
                method: 'POST',
                headers,
                credentials: 'same-origin',
                body: JSON.stringify({ email, password })
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) {
                showError(data.message || '관리자 인증에 실패했습니다.');
                return;
            }
            window.location.href = '/';
        } catch (err) {
            showError('서버 연결에 실패했습니다. 잠시 후 다시 시도해 주세요.');
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = '관리자 로그인';
        }
    });
})();
