(function () {
    'use strict';

    const SECTION_META = {
        dashboard: ['통합 대시보드', 'HomeEye 전체 회원·기기·보안·고객 민원 현황을 실시간으로 모니터링합니다.'],
        users: ['회원 전체 관리', '전체 회원의 계정·권한·등록 기기·접속 이력·민원 이력을 통합 조회하고 원격 조치합니다.'],
        devices: ['기기 · CCTV 관리', '전체 사용자의 카메라/뷰어 기기 현황을 확인하고 이상 기기를 즉시 차단·삭제합니다.'],
        tickets: ['고객 민원 · 문의 (VOC)', '고객이 제기한 문제제기·사용법 문의·불만사항·요구사항·민원을 통합 접수·답변합니다.'],
        notices: ['공지 · FAQ · 사용법 가이드', '고객에게 노출되는 서비스 공지사항·사용법·자주 묻는 질문을 관리합니다.'],
        security: ['보안 · 세션 · 감사로그', '전체 CCTV 접속 이력, 활성 세션 강제 만료, 관리자 행위 감사 로그를 추적합니다.'],
        system: ['시스템 · 보안정책', '내부 데이터 서버 연동 상태와 HomeEyeAdmin에 적용된 다계층 보안 정책을 확인합니다.']
    };

    const CATEGORY_LABEL = {
        BUG: '문제제기/오류', USAGE: '사용법 문의', COMPLAINT: '불만사항',
        FEATURE: '기능 요구사항', CIVIL: '민원제기', SECURITY: '보안 신고', ETC: '기타'
    };
    const STATUS_LABEL = {
        OPEN: '접수 대기', IN_PROGRESS: '처리 중', RESOLVED: '답변 완료', CLOSED: '종결'
    };
    const PRIORITY_LABEL = {
        URGENT: '긴급', HIGH: '높음', NORMAL: '보통', LOW: '낮음'
    };
    const NOTICE_LABEL = {
        NOTICE: '공지사항', GUIDE: '사용법 가이드', FAQ: 'FAQ', MAINTENANCE: '점검 안내', SECURITY: '보안 공지'
    };

    let currentSection = 'dashboard';
    let currentSubtab = 'access-logs';
    let noticeCache = [];

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function badge(text, colorClass) {
        return el('span', 'badge ' + colorClass, text);
    }

    function fmtDate(raw) {
        if (!raw) return '-';
        return String(raw).replace('T', ' ').substring(0, 19);
    }

    function showToast(msg) {
        const t = document.getElementById('toast');
        t.textContent = msg;
        t.hidden = false;
        clearTimeout(showToast._timer);
        showToast._timer = setTimeout(() => { t.hidden = true; }, 3200);
    }

    function getCsrfToken() {
        const meta = document.querySelector('meta[name="admin-csrf-token"]');
        return meta ? (meta.getAttribute('content') || '') : '';
    }

    async function api(url, options) {
        const opts = Object.assign({ credentials: 'same-origin' }, options || {});
        const headers = Object.assign({}, opts.headers || {});
        const method = (opts.method || 'GET').toUpperCase();
        if (method !== 'GET' && method !== 'HEAD') {
            const csrf = getCsrfToken();
            if (csrf) {
                headers['X-Admin-CSRF-Token'] = csrf;
            }
        }
        if (opts.body && typeof opts.body !== 'string') {
            headers['Content-Type'] = 'application/json';
            opts.body = JSON.stringify(opts.body);
        }
        opts.headers = headers;
        const res = await fetch(url, opts);
        if (res.status === 401) {
            window.location.href = '/admin/login';
            throw new Error('UNAUTHORIZED');
        }
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            throw new Error(data.message || ('요청 실패 (HTTP ' + res.status + ')'));
        }
        return data;
    }

    function emptyRow(colspan, msg) {
        const tr = document.createElement('tr');
        const td = el('td', 'muted', msg || '표시할 데이터가 없습니다.');
        td.colSpan = colspan;
        td.style.textAlign = 'center';
        td.style.padding = '24px';
        tr.appendChild(td);
        return tr;
    }

    function switchSection(name) {
        currentSection = name;
        document.querySelectorAll('.nav-item').forEach(btn => {
            btn.classList.toggle('active', btn.dataset.section === name);
        });
        document.querySelectorAll('.panel-section').forEach(sec => {
            sec.classList.toggle('active', sec.id === 'section-' + name);
        });
        const meta = SECTION_META[name] || ['', ''];
        document.getElementById('pageHeading').textContent = meta[0];
        document.getElementById('pageSubheading').textContent = meta[1];
        loadSectionData(name);
    }

    function loadSectionData(name) {
        switch (name) {
            case 'dashboard': loadDashboard(); break;
            case 'users': loadUsers(); break;
            case 'devices': loadDevices(); break;
            case 'tickets': loadTickets(); break;
            case 'notices': loadNotices(); break;
            case 'security': loadSecuritySubtab(currentSubtab); break;
            case 'system': loadSystemStatus(); break;
        }
    }

    // 1. 통합 대시보드
    async function loadDashboard() {
        try {
            const data = await api('/admin/api/dashboard');
            const s = data.stats || {};
            const grid = document.getElementById('kpiGrid');
            grid.replaceChildren();

            const cards = [
                { label: '전체 회원', val: s.totalUsers ?? 0, sub: `관리자 ${s.adminUsers ?? 0} · Google ${s.googleUsers ?? 0}`, cls: '' },
                { label: '등록 기기 (CCTV)', val: s.totalDevices ?? 0, sub: `카메라 ${s.cameraDevices ?? 0} · 뷰어 ${s.viewerDevices ?? 0}`, cls: 'emerald' },
                { label: '활성 세션', val: s.activeSessions ?? 0, sub: `전체 누적 ${s.totalSessions ?? 0}건`, cls: 'purple' },
                { label: '최근 24시간 접속 로그', val: s.logsLast24h ?? 0, sub: `전체 누적 ${s.totalLogs ?? 0}건`, cls: '' },
                { label: '미처리 고객 민원', val: s.openTickets ?? 0, sub: `긴급 ${s.urgentTickets ?? 0}건 · 전체 ${s.totalTickets ?? 0}건`, cls: (s.openTickets > 0 ? 'rose' : 'amber') },
                { label: '게시 중 공지 · FAQ', val: s.publishedNotices ?? 0, sub: `전체 ${s.totalNotices ?? 0}건 · 감사로그 ${s.totalAuditLogs ?? 0}`, cls: 'amber' }
            ];
            cards.forEach(c => {
                const card = el('div', 'kpi-card ' + c.cls);
                card.appendChild(el('div', 'kpi-label', c.label));
                card.appendChild(el('div', 'kpi-value', c.val));
                card.appendChild(el('div', 'kpi-sub', c.sub));
                grid.appendChild(card);
            });

            const navBadge = document.getElementById('navOpenTicketBadge');
            if ((s.openTickets || 0) > 0) {
                navBadge.textContent = String(s.openTickets);
                navBadge.hidden = false;
            } else {
                navBadge.hidden = true;
            }

            const tBody = document.getElementById('dashRecentTickets');
            tBody.replaceChildren();
            const tickets = data.recentTickets || [];
            if (!tickets.length) {
                tBody.appendChild(emptyRow(5, '접수된 고객 민원이 없습니다.'));
            } else {
                tickets.forEach(t => {
                    const tr = document.createElement('tr');
                    tr.style.cursor = 'pointer';
                    tr.addEventListener('click', () => openTicketDetail(t.id));
                    const tdCat = document.createElement('td');
                    tdCat.appendChild(badge(CATEGORY_LABEL[t.category] || t.category, 'badge-blue'));
                    tr.appendChild(tdCat);
                    tr.appendChild(el('td', '', t.title));
                    tr.appendChild(el('td', 'muted', t.reporterEmail));
                    const tdSt = document.createElement('td');
                    tdSt.appendChild(badge(STATUS_LABEL[t.status] || t.status, statusBadgeClass(t.status)));
                    tr.appendChild(tdSt);
                    tr.appendChild(el('td', 'muted', fmtDate(t.createdAt)));
                    tBody.appendChild(tr);
                });
            }

            const lBody = document.getElementById('dashRecentLogs');
            lBody.replaceChildren();
            const logs = data.recentLogs || [];
            if (!logs.length) {
                lBody.appendChild(emptyRow(6, '최근 접속 로그가 없습니다.'));
            } else {
                logs.forEach(l => {
                    const tr = document.createElement('tr');
                    tr.appendChild(el('td', '', l.ownerEmail));
                    tr.appendChild(el('td', '', l.deviceName));
                    const tdEv = document.createElement('td');
                    tdEv.appendChild(badge(l.eventType, 'badge-gray'));
                    tr.appendChild(tdEv);
                    tr.appendChild(el('td', '', l.connectionMode));
                    tr.appendChild(el('td', 'mono', l.clientIp || '-'));
                    tr.appendChild(el('td', 'muted', fmtDate(l.createdAt)));
                    lBody.appendChild(tr);
                });
            }
            updateHealthPill(true);
        } catch (err) {
            updateHealthPill(false);
            showToast(err.message);
        }
    }

    // 2. 회원 관리
    async function loadUsers() {
        const kw = document.getElementById('userSearch').value.trim();
        const role = document.getElementById('userRoleFilter').value;
        const prov = document.getElementById('userProviderFilter').value;
        const params = new URLSearchParams({ keyword: kw, role, provider: prov });
        try {
            const list = await api('/admin/api/users?' + params.toString());
            const tbody = document.getElementById('usersTableBody');
            tbody.replaceChildren();
            if (!list.length) {
                tbody.appendChild(emptyRow(8, '조건에 맞는 회원이 없습니다.'));
                return;
            }
            list.forEach(u => {
                const tr = document.createElement('tr');
                tr.appendChild(el('td', 'mono', u.id));
                tr.appendChild(el('td', '', u.email));
                tr.appendChild(el('td', '', u.nickname));
                const tdProv = document.createElement('td');
                tdProv.appendChild(badge(u.provider, u.provider === 'GOOGLE' ? 'badge-blue' : 'badge-gray'));
                tr.appendChild(tdProv);
                const tdRole = document.createElement('td');
                tdRole.appendChild(badge(u.role, u.role === 'ADMIN' ? 'badge-purple' : 'badge-green'));
                tr.appendChild(tdRole);
                tr.appendChild(el('td', '', String(u.deviceCount)));
                tr.appendChild(el('td', 'muted', fmtDate(u.createdAt)));

                const tdAct = document.createElement('td');
                const grp = el('div', 'action-group');
                const btnDetail = el('button', 'btn btn-sm btn-secondary', '상세');
                btnDetail.type = 'button';
                btnDetail.addEventListener('click', () => openUserDetail(u.id));

                const nextRole = u.role === 'ADMIN' ? 'USER' : 'ADMIN';
                const btnRole = el('button', 'btn btn-sm btn-primary', nextRole === 'ADMIN' ? 'ADMIN 승격' : 'USER 전환');
                btnRole.type = 'button';
                btnRole.addEventListener('click', () => changeUserRole(u.id, u.email, nextRole));

                const btnLogout = el('button', 'btn btn-sm btn-danger-outline', '강제 로그아웃');
                btnLogout.type = 'button';
                btnLogout.addEventListener('click', () => forceLogoutUser(u.id, u.email));

                grp.append(btnDetail, btnRole, btnLogout);
                tdAct.appendChild(grp);
                tr.appendChild(tdAct);
                tbody.appendChild(tr);
            });
        } catch (err) {
            showToast(err.message);
        }
    }

    async function openUserDetail(userId) {
        try {
            const data = await api('/admin/api/users/' + encodeURIComponent(userId));
            const u = data.user;
            document.getElementById('userDetailTitle').textContent = `회원 상세 — ${u.nickname} (${u.email})`;
            const body = document.getElementById('userDetailBody');
            body.replaceChildren();

            const meta = el('div', 'detail-meta');
            meta.append(
                badge('ID: ' + u.id, 'badge-gray'),
                badge('권한: ' + u.role, u.role === 'ADMIN' ? 'badge-purple' : 'badge-green'),
                badge('가입: ' + u.provider, 'badge-blue'),
                badge('가입일: ' + fmtDate(u.createdAt), 'badge-gray')
            );
            body.appendChild(meta);

            body.appendChild(el('div', 'sub-section-title', `등록 기기 (${(data.devices || []).length}대)`));
            body.appendChild(buildSimpleTable(
                ['기기명', '역할', '기기 ID', '등록일'],
                (data.devices || []).map(d => [d.deviceName, d.deviceRole, d.deviceId, fmtDate(d.createdAt)])
            ));

            body.appendChild(el('div', 'sub-section-title', `최근 접속 감사 로그 (${(data.logs || []).length}건)`));
            body.appendChild(buildSimpleTable(
                ['시각', '기기명', '이벤트', '연결모드', 'IP'],
                (data.logs || []).slice(0, 10).map(l => [fmtDate(l.createdAt), l.deviceName, l.eventType, l.connectionMode, l.clientIp || '-'])
            ));

            body.appendChild(el('div', 'sub-section-title', `고객 민원 · 문의 이력 (${(data.tickets || []).length}건)`));
            body.appendChild(buildSimpleTable(
                ['유형', '상태', '제목', '접수일'],
                (data.tickets || []).map(t => [CATEGORY_LABEL[t.category] || t.category, STATUS_LABEL[t.status] || t.status, t.title, fmtDate(t.createdAt)])
            ));

            document.getElementById('userDetailModal').hidden = false;
        } catch (err) {
            showToast(err.message);
        }
    }

    function buildSimpleTable(headers, rows) {
        const wrap = el('div', 'table-wrap');
        const table = el('table', 'data-table');
        const thead = document.createElement('thead');
        const htr = document.createElement('tr');
        headers.forEach(h => htr.appendChild(el('th', '', h)));
        thead.appendChild(htr);
        table.appendChild(thead);

        const tbody = document.createElement('tbody');
        if (!rows.length) {
            tbody.appendChild(emptyRow(headers.length, '기록이 없습니다.'));
        } else {
            rows.forEach(r => {
                const tr = document.createElement('tr');
                r.forEach(cell => tr.appendChild(el('td', '', cell)));
                tbody.appendChild(tr);
            });
        }
        table.appendChild(tbody);
        wrap.appendChild(table);
        return wrap;
    }

    async function changeUserRole(userId, email, role) {
        if (!confirm(`${email} 계정의 권한을 ${role}(으)로 변경하시겠습니까?`)) return;
        try {
            await api('/admin/api/users/' + encodeURIComponent(userId) + '/role', {
                method: 'PUT',
                body: { role }
            });
            showToast('회원 권한이 변경되었습니다.');
            loadUsers();
        } catch (err) {
            showToast(err.message);
        }
    }

    async function forceLogoutUser(userId, email) {
        if (!confirm(`${email} 계정의 모든 기기 세션을 즉시 강제 로그아웃하시겠습니까?`)) return;
        try {
            const res = await api('/admin/api/users/' + encodeURIComponent(userId) + '/force-logout', { method: 'POST' });
            showToast(`${email} 강제 로그아웃 완료 (무효화 세션 ${res.revokedCount ?? 0}건)`);
            loadUsers();
        } catch (err) {
            showToast(err.message);
        }
    }

    // 3. 기기 · CCTV 관리
    async function loadDevices() {
        const kw = document.getElementById('deviceSearch').value.trim();
        const role = document.getElementById('deviceRoleFilter').value;
        const params = new URLSearchParams({ keyword: kw, role });
        try {
            const list = await api('/admin/api/devices?' + params.toString());
            const tbody = document.getElementById('devicesTableBody');
            tbody.replaceChildren();
            if (!list.length) {
                tbody.appendChild(emptyRow(6, '등록된 기기가 없습니다.'));
                return;
            }
            list.forEach(d => {
                const tr = document.createElement('tr');
                tr.appendChild(el('td', '', d.deviceName));
                const tdRole = document.createElement('td');
                tdRole.appendChild(badge(d.deviceRole, d.deviceRole === 'CAMERA' ? 'badge-blue' : 'badge-green'));
                tr.appendChild(tdRole);
                tr.appendChild(el('td', '', `${d.ownerNickname} (${d.ownerEmail})`));
                tr.appendChild(el('td', 'mono', d.deviceId));
                tr.appendChild(el('td', 'muted', fmtDate(d.createdAt)));
                const tdAct = document.createElement('td');
                const btnDel = el('button', 'btn btn-sm btn-danger-outline', '강제 삭제');
                btnDel.type = 'button';
                btnDel.addEventListener('click', () => deleteDevice(d.id, d.deviceName));
                tdAct.appendChild(btnDel);
                tr.appendChild(tdAct);
                tbody.appendChild(tr);
            });
        } catch (err) {
            showToast(err.message);
        }
    }

    async function deleteDevice(devicePk, name) {
        if (!confirm(`기기 '${name}'을(를) 강제 삭제하고 관련 세션을 즉시 차단하시겠습니까?`)) return;
        try {
            await api('/admin/api/devices/' + encodeURIComponent(devicePk), { method: 'DELETE' });
            showToast('기기가 삭제되었습니다.');
            loadDevices();
        } catch (err) {
            showToast(err.message);
        }
    }

    // 4. 고객 민원 · VOC 관리
    async function loadTickets() {
        const params = new URLSearchParams({
            keyword: document.getElementById('ticketSearch').value.trim(),
            category: document.getElementById('ticketCategoryFilter').value,
            status: document.getElementById('ticketStatusFilter').value,
            priority: document.getElementById('ticketPriorityFilter').value
        });
        try {
            const list = await api('/admin/api/tickets?' + params.toString());
            const tbody = document.getElementById('ticketsTableBody');
            tbody.replaceChildren();
            if (!list.length) {
                tbody.appendChild(emptyRow(8, '조건에 맞는 고객 민원/문의가 없습니다.'));
                return;
            }
            list.forEach(t => {
                const tr = document.createElement('tr');
                const tdCat = document.createElement('td');
                tdCat.appendChild(badge(CATEGORY_LABEL[t.category] || t.category, 'badge-blue'));
                const tdPri = document.createElement('td');
                tdPri.appendChild(badge(PRIORITY_LABEL[t.priority] || t.priority, priorityBadgeClass(t.priority)));
                const tdSt = document.createElement('td');
                tdSt.appendChild(badge(STATUS_LABEL[t.status] || t.status, statusBadgeClass(t.status)));
                tr.append(tdCat, tdPri, tdSt);
                tr.appendChild(el('td', '', t.title));
                tr.appendChild(el('td', 'muted', `${t.reporterNickname || '고객'} (${t.reporterEmail})`));
                tr.appendChild(el('td', 'muted', t.assignedAdminEmail || '-'));
                tr.appendChild(el('td', 'muted', fmtDate(t.createdAt)));
                const tdAct = document.createElement('td');
                const btnOpen = el('button', 'btn btn-sm btn-primary', '상세/답변');
                btnOpen.type = 'button';
                btnOpen.addEventListener('click', () => openTicketDetail(t.id));
                tdAct.appendChild(btnOpen);
                tr.appendChild(tdAct);
                tbody.appendChild(tr);
            });
        } catch (err) {
            showToast(err.message);
        }
    }

    async function openTicketDetail(ticketId) {
        try {
            const t = await api('/admin/api/tickets/' + encodeURIComponent(ticketId));
            document.getElementById('ticketModalTitle').textContent = `[${CATEGORY_LABEL[t.category] || t.category}] ${t.title}`;
            const meta = document.getElementById('ticketDetailMeta');
            meta.replaceChildren(
                badge('ID: ' + t.id, 'badge-gray'),
                badge('고객: ' + t.reporterEmail, 'badge-blue'),
                badge('접수: ' + fmtDate(t.createdAt), 'badge-gray'),
                badge('기기: ' + (t.deviceInfo || '미기재'), 'badge-gray'),
                badge('IP: ' + (t.clientIp || '-'), 'badge-gray')
            );
            document.getElementById('ticketDetailContent').textContent = t.content || '';
            document.getElementById('replyTicketId').value = t.id;
            document.getElementById('replyStatus').value = t.status;
            document.getElementById('replyPriority').value = t.priority;
            document.getElementById('replyAdminText').value = t.adminReply || '';
            document.getElementById('replyInternalMemo').value = t.internalMemo || '';
            document.getElementById('ticketDetailModal').hidden = false;
        } catch (err) {
            showToast(err.message);
        }
    }

    // 5. 공지사항 · FAQ
    async function loadNotices() {
        try {
            const list = await api('/admin/api/notices');
            noticeCache = list;
            const tbody = document.getElementById('noticesTableBody');
            tbody.replaceChildren();
            if (!list.length) {
                tbody.appendChild(emptyRow(7, '등록된 공지사항/FAQ가 없습니다.'));
                return;
            }
            list.forEach(n => {
                const tr = document.createElement('tr');
                const tdCat = document.createElement('td');
                tdCat.appendChild(badge(NOTICE_LABEL[n.category] || n.category, 'badge-purple'));
                tr.appendChild(tdCat);
                tr.appendChild(el('td', '', n.title));
                const tdPin = document.createElement('td');
                tdPin.appendChild(badge(n.pinned ? '고정' : '일반', n.pinned ? 'badge-amber' : 'badge-gray'));
                const tdPub = document.createElement('td');
                tdPub.appendChild(badge(n.published ? '공개' : '비공개', n.published ? 'badge-green' : 'badge-gray'));
                tr.append(tdPin, tdPub);
                tr.appendChild(el('td', 'muted', n.authorEmail));
                tr.appendChild(el('td', 'muted', fmtDate(n.createdAt)));

                const tdAct = document.createElement('td');
                const grp = el('div', 'action-group');
                const btnEdit = el('button', 'btn btn-sm btn-secondary', '수정');
                btnEdit.type = 'button';
                btnEdit.addEventListener('click', () => openNoticeModal(n));
                const btnDel = el('button', 'btn btn-sm btn-danger-outline', '삭제');
                btnDel.type = 'button';
                btnDel.addEventListener('click', () => deleteNotice(n.id, n.title));
                grp.append(btnEdit, btnDel);
                tdAct.appendChild(grp);
                tr.appendChild(tdAct);
                tbody.appendChild(tr);
            });
        } catch (err) {
            showToast(err.message);
        }
    }

    function openNoticeModal(notice) {
        document.getElementById('noticeModalTitle').textContent = notice ? '공지사항 · FAQ 수정' : '공지사항 · FAQ 등록';
        document.getElementById('noticeId').value = notice ? notice.id : '';
        document.getElementById('noticeCategory').value = notice ? notice.category : 'NOTICE';
        document.getElementById('noticeTitle').value = notice ? notice.title : '';
        document.getElementById('noticeContent').value = notice ? notice.content : '';
        document.getElementById('noticePinned').checked = notice ? Boolean(notice.pinned) : false;
        document.getElementById('noticePublished').checked = notice ? Boolean(notice.published) : true;
        document.getElementById('noticeModal').hidden = false;
    }

    async function deleteNotice(id, title) {
        if (!confirm(`공지 '${title}'을(를) 삭제하시겠습니까?`)) return;
        try {
            await api('/admin/api/notices/' + encodeURIComponent(id), { method: 'DELETE' });
            showToast('공지가 삭제되었습니다.');
            loadNotices();
        } catch (err) {
            showToast(err.message);
        }
    }

    // 6. 보안 · 세션 · 감사 로그
    function loadSecuritySubtab(tab) {
        currentSubtab = tab;
        document.querySelectorAll('.subtab').forEach(b => b.classList.toggle('active', b.dataset.subtab === tab));
        document.querySelectorAll('.subtab-panel').forEach(p => p.classList.toggle('active', p.id === 'subtab-' + tab));
        if (tab === 'access-logs') loadAccessLogs();
        else if (tab === 'sessions') loadSessions();
        else if (tab === 'audit-logs') loadAuditLogs();
    }

    async function loadAccessLogs() {
        const params = new URLSearchParams({
            keyword: document.getElementById('logSearch').value.trim(),
            eventType: document.getElementById('logEventFilter').value
        });
        try {
            const list = await api('/admin/api/logs?' + params.toString());
            const tbody = document.getElementById('accessLogsTableBody');
            tbody.replaceChildren();
            if (!list.length) {
                tbody.appendChild(emptyRow(6, '접속 감사 로그가 없습니다.'));
                return;
            }
            list.forEach(l => {
                const tr = document.createElement('tr');
                tr.appendChild(el('td', 'muted', fmtDate(l.createdAt)));
                tr.appendChild(el('td', '', l.ownerEmail));
                tr.appendChild(el('td', '', l.deviceName));
                const tdEv = document.createElement('td');
                tdEv.appendChild(badge(l.eventType, 'badge-blue'));
                tr.appendChild(tdEv);
                tr.appendChild(el('td', '', l.connectionMode));
                tr.appendChild(el('td', 'mono', l.clientIp || '-'));
                tbody.appendChild(tr);
            });
        } catch (err) {
            showToast(err.message);
        }
    }

    async function loadSessions() {
        const params = new URLSearchParams({
            keyword: document.getElementById('sessionSearch').value.trim(),
            activeOnly: String(document.getElementById('sessionActiveOnly').checked)
        });
        try {
            const list = await api('/admin/api/sessions?' + params.toString());
            const tbody = document.getElementById('sessionsTableBody');
            tbody.replaceChildren();
            if (!list.length) {
                tbody.appendChild(emptyRow(7, '조회된 세션이 없습니다.'));
                return;
            }
            list.forEach(s => {
                const tr = document.createElement('tr');
                const tdSt = document.createElement('td');
                tdSt.appendChild(badge(s.active ? '활성' : (s.revoked ? '무효화됨' : '만료됨'), s.active ? 'badge-green' : 'badge-gray'));
                tr.appendChild(tdSt);
                tr.appendChild(el('td', '', s.ownerEmail));
                tr.appendChild(el('td', 'mono', s.deviceId));
                tr.appendChild(el('td', 'mono', s.clientIp || '-'));
                tr.appendChild(el('td', 'muted', fmtDate(s.createdAt)));
                tr.appendChild(el('td', 'muted', fmtDate(s.expiresAt)));
                const tdAct = document.createElement('td');
                if (s.active) {
                    const btn = el('button', 'btn btn-sm btn-danger-outline', '즉시 만료');
                    btn.type = 'button';
                    btn.addEventListener('click', () => revokeSession(s.id, s.ownerEmail));
                    tdAct.appendChild(btn);
                } else {
                    tdAct.textContent = '-';
                }
                tr.appendChild(tdAct);
                tbody.appendChild(tr);
            });
        } catch (err) {
            showToast(err.message);
        }
    }

    async function revokeSession(id, email) {
        if (!confirm(`${email}의 해당 세션을 즉시 만료하시겠습니까?`)) return;
        try {
            await api('/admin/api/sessions/' + encodeURIComponent(id) + '/revoke', { method: 'POST' });
            showToast('세션이 즉시 만료되었습니다.');
            loadSessions();
        } catch (err) {
            showToast(err.message);
        }
    }

    async function loadAuditLogs() {
        try {
            const list = await api('/admin/api/audit-logs');
            const tbody = document.getElementById('auditLogsTableBody');
            tbody.replaceChildren();
            if (!list.length) {
                tbody.appendChild(emptyRow(6, '관리자 행위 감사 로그가 없습니다.'));
                return;
            }
            list.forEach(a => {
                const tr = document.createElement('tr');
                tr.appendChild(el('td', 'muted', fmtDate(a.createdAt)));
                tr.appendChild(el('td', '', a.adminEmail));
                const tdAct = document.createElement('td');
                tdAct.appendChild(badge(a.actionType, 'badge-purple'));
                tr.appendChild(tdAct);
                tr.appendChild(el('td', 'mono', `${a.targetType} / ${a.targetId || '-'}`));
                tr.appendChild(el('td', '', a.summary));
                tr.appendChild(el('td', 'mono', a.clientIp || '-'));
                tbody.appendChild(tr);
            });
        } catch (err) {
            showToast(err.message);
        }
    }

    // 7. 시스템 & 보안 정책
    async function loadSystemStatus() {
        try {
            const data = await api('/admin/api/system/status');
            updateHealthPill(Boolean(data.dataServerHealthy));
            document.getElementById('systemServerTime').textContent = '서버 기준 시각: ' + fmtDate(data.serverTime);
            const tbody = document.getElementById('securityPoliciesBody');
            tbody.replaceChildren();
            (data.securityPolicies || []).forEach(p => {
                const tr = document.createElement('tr');
                tr.appendChild(el('td', '', p.name));
                const tdSt = document.createElement('td');
                tdSt.appendChild(badge(p.status, 'badge-green'));
                tr.appendChild(tdSt);
                tr.appendChild(el('td', '', p.detail));
                tbody.appendChild(tr);
            });
        } catch (err) {
            showToast(err.message);
        }
    }

    function updateHealthPill(ok) {
        const pill = document.getElementById('serverHealthPill');
        pill.textContent = ok ? '● HomeEyeData 정상 연동' : '● HomeEyeData 연결 확인 필요';
        pill.className = 'status-pill ' + (ok ? 'ok' : 'err');
    }

    function statusBadgeClass(st) {
        if (st === 'OPEN') return 'badge-red';
        if (st === 'IN_PROGRESS') return 'badge-amber';
        if (st === 'RESOLVED') return 'badge-green';
        return 'badge-gray';
    }

    function priorityBadgeClass(p) {
        if (p === 'URGENT') return 'badge-red';
        if (p === 'HIGH') return 'badge-amber';
        if (p === 'NORMAL') return 'badge-blue';
        return 'badge-gray';
    }

    // 이벤트 바인딩
    document.querySelectorAll('.nav-item').forEach(btn => {
        btn.addEventListener('click', () => switchSection(btn.dataset.section));
    });
    document.querySelectorAll('[data-jump]').forEach(btn => {
        btn.addEventListener('click', () => switchSection(btn.dataset.jump));
    });
    document.querySelectorAll('.subtab').forEach(btn => {
        btn.addEventListener('click', () => loadSecuritySubtab(btn.dataset.subtab));
    });
    document.querySelectorAll('[data-close-modal]').forEach(btn => {
        btn.addEventListener('click', () => {
            document.getElementById(btn.dataset.closeModal).hidden = true;
        });
    });

    document.getElementById('btnGlobalRefresh').addEventListener('click', () => loadSectionData(currentSection));
    document.getElementById('btnSearchUsers').addEventListener('click', loadUsers);
    document.getElementById('btnSearchDevices').addEventListener('click', loadDevices);
    document.getElementById('btnSearchTickets').addEventListener('click', loadTickets);
    document.getElementById('btnSearchLogs').addEventListener('click', loadAccessLogs);
    document.getElementById('btnSearchSessions').addEventListener('click', loadSessions);

    document.getElementById('btnOpenNewTicket').addEventListener('click', () => {
        document.getElementById('newTicketForm').reset();
        document.getElementById('newTicketModal').hidden = false;
    });
    document.getElementById('btnOpenNewNotice').addEventListener('click', () => openNoticeModal(null));

    document.getElementById('newTicketForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const reporterEmail = document.getElementById('newTicketEmail').value.trim();
        const reporterNickname = document.getElementById('newTicketNickname').value.trim();
        const title = document.getElementById('newTicketTitle').value.trim();
        const deviceInfo = document.getElementById('newTicketDevice').value.trim();
        const content = document.getElementById('newTicketContent').value.trim();

        if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(reporterEmail) || reporterEmail.length > 100) {
            showToast('유효한 고객 이메일을 입력해 주세요. (최대 100자)');
            return;
        }
        if (reporterNickname.length > 50) {
            showToast('닉네임은 최대 50자까지 입력할 수 있습니다.');
            return;
        }
        if (title.length < 2 || title.length > 200) {
            showToast('제목은 2자 이상 200자 이하로 입력해 주세요.');
            return;
        }
        if (deviceInfo.length > 200) {
            showToast('기기/환경 정보는 최대 200자까지 입력할 수 있습니다.');
            return;
        }
        if (content.length < 5 || content.length > 5000) {
            showToast('상세 내용은 5자 이상 5,000자 이하로 입력해 주세요.');
            return;
        }

        try {
            await api('/admin/api/tickets', {
                method: 'POST',
                body: {
                    reporterEmail,
                    reporterNickname,
                    category: document.getElementById('newTicketCategory').value,
                    priority: document.getElementById('newTicketPriority').value,
                    title,
                    deviceInfo,
                    content
                }
            });
            document.getElementById('newTicketModal').hidden = true;
            showToast('고객 민원/문의가 접수되었습니다.');
            loadTickets();
        } catch (err) {
            showToast(err.message);
        }
    });

    document.getElementById('ticketReplyForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const id = document.getElementById('replyTicketId').value;
        const status = document.getElementById('replyStatus').value;
        const adminReply = document.getElementById('replyAdminText').value.trim();
        const internalMemo = document.getElementById('replyInternalMemo').value.trim();

        if (status === 'RESOLVED' && !adminReply) {
            showToast("'답변 완료' 상태로 저장하려면 고객 회신 답변을 입력해 주세요.");
            return;
        }
        if (adminReply.length > 5000) {
            showToast('관리자 답변은 최대 5,000자까지 입력할 수 있습니다.');
            return;
        }
        if (internalMemo.length > 3000) {
            showToast('내부 메모는 최대 3,000자까지 입력할 수 있습니다.');
            return;
        }

        try {
            await api('/admin/api/tickets/' + encodeURIComponent(id) + '/reply', {
                method: 'PUT',
                body: {
                    status,
                    priority: document.getElementById('replyPriority').value,
                    adminReply,
                    internalMemo
                }
            });
            document.getElementById('ticketDetailModal').hidden = true;
            showToast('민원 답변 및 상태가 저장되었습니다.');
            loadTickets();
        } catch (err) {
            showToast(err.message);
        }
    });

    document.getElementById('btnDeleteTicket').addEventListener('click', async () => {
        const id = document.getElementById('replyTicketId').value;
        if (!confirm('이 민원/문의 기록을 영구 삭제하시겠습니까?')) return;
        try {
            await api('/admin/api/tickets/' + encodeURIComponent(id), { method: 'DELETE' });
            document.getElementById('ticketDetailModal').hidden = true;
            showToast('민원 기록이 삭제되었습니다.');
            loadTickets();
        } catch (err) {
            showToast(err.message);
        }
    });

    document.getElementById('noticeForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const id = document.getElementById('noticeId').value;
        const title = document.getElementById('noticeTitle').value.trim();
        const content = document.getElementById('noticeContent').value.trim();

        if (title.length < 2 || title.length > 200) {
            showToast('공지 제목은 2자 이상 200자 이하로 입력해 주세요.');
            return;
        }
        if (content.length < 5 || content.length > 10000) {
            showToast('공지 내용은 5자 이상 10,000자 이하로 입력해 주세요.');
            return;
        }

        const payload = {
            category: document.getElementById('noticeCategory').value,
            title,
            content,
            pinned: document.getElementById('noticePinned').checked,
            published: document.getElementById('noticePublished').checked
        };
        try {
            if (id) {
                await api('/admin/api/notices/' + encodeURIComponent(id), { method: 'PUT', body: payload });
                showToast('공지사항이 수정되었습니다.');
            } else {
                await api('/admin/api/notices', { method: 'POST', body: payload });
                showToast('새 공지사항이 등록되었습니다.');
            }
            document.getElementById('noticeModal').hidden = true;
            loadNotices();
        } catch (err) {
            showToast(err.message);
        }
    });

    document.getElementById('btnLogout').addEventListener('click', async () => {
        try {
            await api('/admin/api/logout', { method: 'POST' });
        } catch (ignored) {
        }
        window.location.href = '/admin/login';
    });

    // 초기 진입 로드
    loadDashboard();
})();
