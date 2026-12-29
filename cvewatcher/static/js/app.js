(function () {
    const TOKEN_KEY = "cvewatcher_token";
    const REFRESH_KEY = "cvewatcher_refresh_token";
    const EMAIL_KEY = "cvewatcher_email";
    const THEME_KEY = "cvewatcher_theme";

    const $ = (id) => document.getElementById(id);
    const token = () => localStorage.getItem(TOKEN_KEY);
    const refreshToken = () => localStorage.getItem(REFRESH_KEY);
    const authHeaders = () => ({ Authorization: "Bearer " + token() });

    const SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
    const SEV_CLASS = {
        CRITICAL: "sev-critical",
        HIGH: "sev-high",
        MEDIUM: "sev-medium",
        LOW: "sev-low",
        UNKNOWN: "sev-unknown",
    };
    const SEV_VAR = {
        CRITICAL: "--sev-critical",
        HIGH: "--sev-high",
        MEDIUM: "--sev-medium",
        LOW: "--sev-low",
        UNKNOWN: "--sev-unknown",
    };
    const STATUS_LABELS = {
        open: "Open",
        acknowledged: "Acknowledged",
        fixed: "Fixed",
        false_positive: "False positive",
        accepted_risk: "Accepted risk",
    };
    const SUPPRESSED = new Set(["fixed", "false_positive", "accepted_risk"]);
    const SECTION_TITLES = {
        overview: "Overview",
        assets: "Assets",
        projects: "Projects",
        findings: "Vulnerabilities",
        history: "History",
        team: "Team",
        admin: "Administration",
    };
    const EDIT_SVG =
        '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>';
    const TRASH_SVG =
        '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/></svg>';

    const NOTE_SVG =
        '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8"/><path d="M8 17h5"/></svg>';
    const CHEVRON_SVG =
        '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m9 18 6-6-6-6"/></svg>';

    function esc(s) {
        return String(s).replace(
            /[&<>"']/g,
            (c) =>
                ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]
        );
    }

    function errorText(data, fallback) {
        // FastAPI validation errors carry a list of {msg} objects.
        if (Array.isArray(data.detail)) {
            return data.detail.map((d) => d.msg.replace(/^Value error, /, "")).join("; ");
        }
        return data.detail || fallback;
    }

    const formatCount = (n) => Number(n || 0).toLocaleString();

    // --- Toast -------------------------------------------------------------
    // One message at a time, at the bottom of the screen; an optional action
    // (e.g. Undo) keeps it up for longer.
    let toastTimer = null;
    function showToast(text, { error = false, action = null, onAction = null } = {}) {
        const box = $("toast");
        const btn = $("toastAction");
        clearTimeout(toastTimer);
        $("toastText").textContent = text;
        box.className = "toast" + (error ? " toast--error" : "");
        btn.classList.toggle("hidden", !action);
        btn.textContent = action || "";
        btn.onclick = action
            ? () => {
                  hideToast();
                  onAction();
              }
            : null;
        toastTimer = setTimeout(hideToast, action ? 8000 : 5000);
    }
    function hideToast() {
        clearTimeout(toastTimer);
        $("toast").classList.add("hidden");
    }

    // --- Show password -----------------------------------------------------
    const eyeIcon = (paths) =>
        '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" ' +
        `stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths}</svg>`;
    const EYE_SVG = eyeIcon(
        '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z" /><circle cx="12" cy="12" r="3" />'
    );
    const EYE_OFF_SVG = eyeIcon(
        '<path d="M10.6 5.1A10.4 10.4 0 0 1 12 5c6.5 0 10 7 10 7a17.6 17.6 0 0 1-3 3.9" />' +
            '<path d="M6.6 6.6A17.3 17.3 0 0 0 2 12s3.5 7 10 7a10 10 0 0 0 5.4-1.6" />' +
            '<path d="M9.9 9.9a3 3 0 0 0 4.2 4.2" /><path d="m2 2 20 20" />'
    );

    function showPassword(input, shown) {
        input.type = shown ? "text" : "password";
        const button = input.nextElementSibling;
        button.innerHTML = shown ? EYE_OFF_SVG : EYE_SVG;
        button.setAttribute("aria-label", shown ? "Hide password" : "Show password");
    }

    function addPasswordToggle(input) {
        // The button joins the input's label: keep its text out of the input's name.
        input.setAttribute("aria-label", input.closest("label").firstChild.textContent.trim());
        const field = document.createElement("span");
        field.className = "password-field";
        const button = document.createElement("button");
        button.type = "button";
        button.className = "password-field__toggle";
        input.replaceWith(field);
        field.append(input, button);
        showPassword(input, false);
        // Pressing it leaves the focus, and the caret, in the input.
        button.addEventListener("mousedown", (e) => e.preventDefault());
        button.addEventListener("click", () => showPassword(input, input.type === "password"));
        // Hidden again once sent, or when the form is cleared or closed.
        const hide = () => showPassword(input, false);
        input.form.addEventListener("submit", hide);
        input.form.addEventListener("reset", hide);
    }
    ["loginPassword", "resetPassword", "resetConfirm", "pwdCurrent", "pwdNew", "pwdConfirm", "deletePassword"]
        .map($)
        .forEach(addPasswordToggle);

    // --- Theme -------------------------------------------------------------
    // Without transitions: the elements that have one would reach their new
    // colours after the rest of the page.
    function applyTheme(theme) {
        const root = document.documentElement;
        root.classList.add("theme-switching");
        root.setAttribute("data-theme", theme);
        document
            .querySelectorAll("#themeSegment [data-theme-set]")
            .forEach((b) => b.classList.toggle("is-active", b.dataset.themeSet === theme));
        // Reading a layout value applies the new colours before transitions return.
        void root.offsetHeight;
        root.classList.remove("theme-switching");
    }
    function setTheme(theme) {
        localStorage.setItem(THEME_KEY, theme);
        applyTheme(theme);
    }

    // --- Auth --------------------------------------------------------------
    let authMode = "login";
    let refreshPromise = null;

    // Exchanges the refresh token for a new access token. Concurrent 401s
    // share a single in-flight request instead of racing separate refreshes.
    function refreshAccessToken() {
        const rt = refreshToken();
        if (!rt) return Promise.resolve(false);
        if (!refreshPromise) {
            refreshPromise = fetch("/auth/refresh", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ refresh_token: rt }),
            })
                .then(async (res) => {
                    // Another tab may have rotated the token first: its new pair
                    // is already in localStorage, so the caller can just retry.
                    if (!res.ok) return refreshToken() !== rt;
                    const data = await res.json();
                    localStorage.setItem(TOKEN_KEY, data.access_token);
                    localStorage.setItem(REFRESH_KEY, data.refresh_token);
                    return true;
                })
                .catch(() => false)
                .finally(() => {
                    refreshPromise = null;
                });
        }
        return refreshPromise;
    }

    // fetch() wrapper that attaches the access token and, on a 401, tries a
    // silent refresh + one retry before giving up and logging the user out.
    async function apiFetch(url, options = {}) {
        const from = teamSwitches;
        // The team changed meanwhile: whoever waits for this answer must neither
        // show it nor go on, so it never comes.
        const stale = () => from !== teamSwitches && new Promise(() => {});
        const withAuth = () => ({
            ...options,
            headers: { ...(options.headers || {}), ...authHeaders(), ...teamHeader() },
        });
        let res = await fetch(url, withAuth());
        if (stale()) return stale();
        if (res.status === 401) {
            const refreshed = await refreshAccessToken();
            // Not sent again: it would be about the new team.
            if (stale()) return stale();
            res = refreshed ? await fetch(url, withAuth()) : res;
            if (res.status === 401) logout();
        }
        if (res.status === 404 && inSharedTeam()) {
            const { detail } = await res.clone().json().catch(() => ({}));
            if (detail === "Team not found") leaveView(`You are no longer in the team "${team.name}".`);
        }
        if (res.status === 403) {
            const { detail } = await res.clone().json().catch(() => ({}));
            // Required since this page was opened: enterApp asks for it.
            if (detail === "Turn on two-step sign-in first") location.reload();
        }
        if (stale()) return stale();
        return res;
    }

    function setAuthMode(mode) {
        authMode = mode;
        const register = mode === "register";
        $("usernameField").classList.toggle("hidden", !register);
        $("regPasswordHint").classList.toggle("hidden", !register);
        $("regUsername").required = register;
        $("loginPassword").autocomplete = register ? "new-password" : "current-password";
        $("authSubtitle").textContent = register
            ? "Create your CVE Watcher account"
            : "Sign in to your security dashboard";
        $("authSubmit").textContent = register ? "Create account" : "Sign in";
        $("authToggleText").textContent = register
            ? "Already have an account?"
            : "Don't have an account?";
        $("authToggleLink").textContent = register ? "Sign in" : "Create one";
        $("loginError").classList.add("hidden");
        $("resendVerifyLink").classList.add("hidden");
        $("regUsername").value = "";
        $("loginEmail").value = invite ? invite.email : "";
        $("loginPassword").value = "";
    }

    function toggleAuthMode(event) {
        event.preventDefault();
        setAuthMode(authMode === "login" ? "register" : "login");
        return false;
    }

    // Ask the server for a session; with two-step sign-in on, it asks for a code.
    async function openSession(url, body, failed, code) {
        const res = await fetch(url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ ...body, ...(code ? { second_factor: code } : {}) }),
        });
        const data = await res.json().catch(() => ({}));
        if (res.status === 428) {
            askCode((typed) => openSession(url, body, failed, typed));
            return;
        }
        if (!res.ok) {
            const err = new Error(errorText(data, failed));
            // 403 = right password, but the sign-up is still waiting for confirmation.
            err.unverified = res.status === 403;
            throw err;
        }
        localStorage.setItem(TOKEN_KEY, data.access_token);
        localStorage.setItem(REFRESH_KEY, data.refresh_token);
        localStorage.setItem(EMAIL_KEY, data.user.email);
        endCode();
        enterApp();
    }

    const doLogin = (email, password) => openSession("/auth/login", { email, password }, "Login failed");

    // What to do with the code typed: holds the password only while it is asked.
    let withCode = null;

    function askCode(next) {
        withCode = next;
        $("codeForm").reset();
        $("codeMsg").className = "hidden";
        showAuthCard("codeForm");
        $("codeInput").focus();
    }

    function endCode() {
        if (!withCode) return;
        withCode = null;
        $("codeForm").reset();
        $("loginPassword").value = "";
        showAuthCard("loginForm");
    }

    async function submitCode(event) {
        event.preventDefault();
        $("codeSubmit").disabled = true;
        try {
            await withCode($("codeInput").value);
        } catch (err) {
            showCardMessage("codeMsg", err.message, false);
            $("codeInput").select();
        } finally {
            $("codeSubmit").disabled = false;
        }
    }

    async function submitAuth(event) {
        event.preventDefault();
        $("loginError").classList.add("hidden");
        $("loginNotice").classList.add("hidden");
        $("resendVerifyLink").classList.add("hidden");
        const email = $("loginEmail").value;
        const password = $("loginPassword").value;
        try {
            if (authMode === "register") {
                const username = $("regUsername").value;
                const invited = invite && invite.email === email.trim().toLowerCase();
                const res = await fetch("/auth/register", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        username,
                        email,
                        password,
                        ...(invited ? { invitation: sessionStorage.getItem(INVITE_KEY) } : {}),
                    }),
                });
                const data = await res.json().catch(() => ({}));
                if (!res.ok) {
                    throw new Error(errorText(data, "Registration failed"));
                }
                await checkRegistration();
                if (data.verification_required) {
                    setAuthMode("login");
                    $("loginEmail").value = email;
                    showCardMessage(
                        "loginNotice",
                        "Account created. Open the link we emailed you to activate it, then sign in.",
                        true
                    );
                    return false;
                }
            }
            await doLogin(email, password);
        } catch (err) {
            $("loginError").textContent = err.message;
            $("loginError").classList.remove("hidden");
            $("resendVerifyLink").classList.toggle("hidden", !err.unverified);
        }
        return false;
    }

    async function resendVerification(event) {
        event.preventDefault();
        $("resendVerifyLink").classList.add("hidden");
        $("loginError").classList.add("hidden");
        try {
            const res = await fetch("/auth/resend-verification", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ email: $("loginEmail").value }),
            });
            const data = await res.json().catch(() => ({}));
            showCardMessage(
                res.ok ? "loginNotice" : "loginError",
                res.ok ? data.message : errorText(data, "Could not send the link"),
                res.ok
            );
            if (!res.ok) $("loginError").className = "alert alert--error";
        } catch (_) {
            /* the error box stays hidden; the user can try again */
        }
    }

    // --- Single sign-on (OpenID Connect) -----------------------------------
    const OIDC_ERRORS = {
        provider_unavailable: "The sign-in provider can't be reached right now. Try again later.",
        provider_refused: "Sign-in was cancelled at the provider.",
        invalid_state: "The sign-in took too long or was started elsewhere. Please try again.",
        token_exchange_failed: "The sign-in provider's answer could not be verified.",
        invalid_id_token: "The sign-in provider's answer could not be verified.",
        email_not_verified: "Your provider account has no verified email address.",
        domain_not_allowed: "Accounts from your email domain can't sign in here.",
        no_account: "There is no CVE Watcher account for you yet. Ask an administrator.",
        account_linked_elsewhere: "This email is already linked to a different sign-in identity.",
    };

    function renderOidcButtons(providers) {
        $("oidcButtons").replaceChildren(
            ...providers.map((provider) => {
                const link = document.createElement("a");
                link.className = "btn btn--block";
                link.href = `/auth/oidc/login?provider=${encodeURIComponent(provider.id)}`;
                if (provider.icon) {
                    const icon = document.createElement("img");
                    icon.className = "provider-icon";
                    icon.src = provider.icon;
                    icon.alt = "";
                    link.append(icon);
                }
                link.append(`Sign in with ${provider.name}`);
                return link;
            }),
        );
        $("oidcBlock").classList.toggle("hidden", providers.length === 0);
    }

    // The callback lands on #oidc=<one-time code> or #oidc_error=<reason>.
    async function openOidcLink() {
        const match = location.hash.match(/^#oidc(_error)?=([A-Za-z0-9_.-]+)$/);
        if (!match) return false;
        history.replaceState(null, "", location.pathname + location.search);
        showAuthCard("loginForm");
        if (match[1]) {
            $("loginError").textContent = OIDC_ERRORS[match[2]] || "Sign-in failed.";
            $("loginError").classList.remove("hidden");
            return true;
        }
        try {
            await openSession("/auth/oidc/exchange", { code: match[2] }, "Sign-in failed.");
        } catch (err) {
            $("loginError").textContent = err.message;
            $("loginError").classList.remove("hidden");
        }
        return true;
    }

    // A confirmation link opens the dashboard with #verify=<token>.
    async function openVerifyLink() {
        const match = location.hash.match(/^#verify=([A-Za-z0-9_-]+)$/);
        if (!match) return false;
        history.replaceState(null, "", location.pathname + location.search);
        showAuthCard("loginForm");
        const res = await fetch("/auth/verify-email", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ token: match[1] }),
        }).catch(() => null);
        const data = res ? await res.json().catch(() => ({})) : {};
        if (res && res.ok) {
            showCardMessage("loginNotice", data.message, true);
        } else {
            $("loginError").textContent = errorText(data, "Could not confirm the email");
            $("loginError").classList.remove("hidden");
        }
        return true;
    }

    async function logout() {
        try {
            await fetch("/auth/logout", {
                method: "POST",
                headers: { ...authHeaders(), "Content-Type": "application/json" },
                body: JSON.stringify({ refresh_token: refreshToken() || "" }),
            });
        } catch (_) {
            /* ignore */
        }
        localStorage.removeItem(TOKEN_KEY);
        localStorage.removeItem(REFRESH_KEY);
        localStorage.removeItem(EMAIL_KEY);
        forgetTeam();
        isAdmin = false;
        history.replaceState(null, "", location.pathname + location.search);
        setAuthMode("login");
        showAuthCard("loginForm");
        $("appView").classList.add("hidden");
        $("loginView").classList.remove("hidden");
    }

    async function enterApp() {
        $("loginView").classList.add("hidden");
        // Without a team in this tab, they may have to choose one first.
        if (sessionStorage.getItem(TEAM_KEY)) $("appView").classList.remove("hidden");
        const email = localStorage.getItem(EMAIL_KEY) || "";
        $("userEmail").textContent = email;
        $("userEmailFull").textContent = email;
        $("userAvatar").textContent = initials(email);
        loadVersion();
        // As it was before a reload, until the server answers: nothing moves.
        restoreShell();
        $("teamMenuBtn").disabled = true;
        // First of all: may they go on, which team, and what its role allows.
        await loadProfile();
        if (mustSetUp) {
            $("appView").classList.add("hidden");
            $("loginView").classList.remove("hidden");
            showAuthCard("setupCard");
            return;
        }
        await loadTeams();
        $("teamMenuBtn").disabled = false;
        await joinInvited();
        // Signed out meanwhile: the session had expired.
        if (!token()) return;
        if (!team) await chooseTeam();
        $("appView").classList.remove("hidden");
        renderTeamSwitch();
        const route = readRoute();
        if (route) applyRoute(route);
        else showSection("overview", { replace: true });
        const notice = sessionStorage.getItem(NOTICE_KEY);
        sessionStorage.removeItem(NOTICE_KEY);
        if (notice) showToast(notice);
    }

    // --- Teams --------------------------------------------------------------
    const TEAM_KEY = "cvewatcher_team";
    const SHELL_KEY = "cvewatcher_shell";
    const NOTICE_KEY = "cvewatcher_notice";
    const INVITE_KEY = "cvewatcher_invite";
    const ROLES = { owner: "Owner", admin: "Admin", editor: "Editor", viewer: "Viewer" };
    let teams = [];
    // The current one. Null until loaded or chosen: the personal team, as for the
    // server, which refuses what the role does not allow whatever is shown here.
    let team = null;
    // How many times it changed: tells the answers for an earlier one (apiFetch).
    let teamSwitches = 0;
    // The invitation behind an #invite= link, until it is accepted.
    let invite = null;

    const inSharedTeam = () => Boolean(team && !team.personal);
    const teamHeader = () => (inSharedTeam() ? { "X-Team": team.id } : {});
    const can = (permission) => !team || team.permissions.includes(permission);
    const isMe = (email) => email === localStorage.getItem(EMAIL_KEY);

    async function loadTeams() {
        const res = await apiFetch("/teams").catch(() => null);
        const data = res && res.ok ? await res.json().catch(() => null) : null;
        teams = data ? data.teams : [];
        // Each tab keeps its own team; a new one opens on the account's last.
        const mine = (id) => teams.find((t) => t.id === id);
        team = mine(sessionStorage.getItem(TEAM_KEY)) || mine(data && data.last_team_id) || null;
        if (!team && teams.length === 1) team = teams[0];
    }

    // In this tab, and in the account for the next sign-in on any device.
    async function rememberTeam(id) {
        sessionStorage.setItem(TEAM_KEY, id);
        await apiFetch("/user/last-team", {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ team_id: id }),
        }).catch(() => null);
    }

    function forgetTeam() {
        sessionStorage.removeItem(TEAM_KEY);
        sessionStorage.removeItem(SHELL_KEY);
        teams = [];
        team = null;
    }

    const roleIn = (t) => (t.personal ? "Only you" : ROLES[t.role]);

    const teamButtons = () =>
        teams
            .map(
                (t) =>
                    `<button type="button" class="team-list__item" data-team="${esc(t.id)}"${t === team ? ' aria-current="true"' : ""}><span class="team-list__name">${esc(t.name)}</span><span class="team-list__role">${roleIn(t)}</span></button>`
            )
            .join("");

    // Several teams and none used yet: ask, once.
    async function chooseTeam() {
        if (!teams.length) return;
        $("teamChooserList").innerHTML = teamButtons();
        showAuthCard("teamChooser");
        $("appView").classList.add("hidden");
        $("loginView").classList.remove("hidden");
        $("teamChooserTitle").focus();
        const id = await new Promise((resolve) => {
            $("teamChooserList").onclick = (event) => {
                const button = event.target.closest("[data-team]");
                if (button) resolve(button.dataset.team);
            };
        });
        team = teams.find((t) => t.id === id);
        await rememberTeam(id);
        $("loginView").classList.add("hidden");
        showAuthCard("loginForm");
    }

    function setTeamMenu(open) {
        $("teamMenu").classList.toggle("hidden", !open);
        $("teamMenuBtn").setAttribute("aria-expanded", String(open));
    }

    // The sidebar of this tab, for the next reload. The server still decides.
    function saveShell() {
        if (team) sessionStorage.setItem(SHELL_KEY, JSON.stringify({ teams, id: team.id, isAdmin }));
    }

    function restoreShell() {
        const saved = JSON.parse(sessionStorage.getItem(SHELL_KEY) || "null");
        if (!saved || saved.id !== sessionStorage.getItem(TEAM_KEY)) return;
        teams = saved.teams;
        team = teams.find((t) => t.id === saved.id) || null;
        isAdmin = saved.isAdmin;
        renderAdmin();
        renderTeamSwitch();
    }

    function renderAdmin() {
        $("adminBadge").classList.toggle("hidden", !isAdmin);
        $("adminNav").classList.toggle("hidden", !isAdmin);
    }

    function renderTeamSwitch() {
        saveShell();
        $("teamCurrent").textContent = team ? team.name : "Personal";
        $("teamCurrentRole").textContent = team ? roleIn(team) : "";
        $("teamMenuList").innerHTML = teamButtons();
        document.querySelectorAll("[data-shared]").forEach((el) => {
            el.classList.toggle("not-allowed", !inSharedTeam());
        });
        document.querySelectorAll("[data-needs]").forEach((el) => {
            el.classList.toggle("not-allowed", !can(el.dataset.needs));
        });
        $("appView").classList.toggle("no-triage", !can("findings:triage"));
        $("panelStatus").disabled = !can("findings:triage");
        $("panelNotes").readOnly = !can("findings:triage");
    }

    // In place, on the same page: the old content stays, dimmed, until the new
    // team's is ready.
    async function openTeam(id, { section = currentSection, notice = "" } = {}) {
        const next = teams.find((t) => t.id === id);
        if (!next || !closePanel()) return;
        teamSwitches++;
        const mine = teamSwitches;
        team = next;
        rememberTeam(id);
        if (section === "team" && team.personal) section = "overview";
        clearTeamData(section);
        renderTeamSwitch();
        if (notice) showToast(notice);
        const content = document.querySelector(".content");
        content.classList.add("is-switching");
        try {
            await showSection(section, { replace: true, keep: section === currentSection });
        } finally {
            if (mine === teamSwitches) content.classList.remove("is-switching");
        }
    }

    // Nothing of the other team may be left to see, or to act on. What the page
    // being shown has is replaced when its new data arrives.
    function clearTeamData(section) {
        hideToast(); // its "Undo" is about the other team
        Object.keys(MODAL_CLOSERS).forEach((id) => {
            if (!$(id).classList.contains("hidden")) MODAL_CLOSERS[id]();
        });
        // Their requests were dropped with the team.
        document.querySelectorAll(".is-busy").forEach((el) => el.classList.remove("is-busy"));
        $("inviteSubmit").disabled = false;
        $("inviteMsg").className = "hidden";
        $("inviteForm").reset();
        $("inviteRole").innerHTML = "";
        clearTimeout(findSearchTimer);
        watchScans(0);
        lastScanInfo = null;
        selectPage(false);
        assets = [];
        exposureById = null;
        projectId = null;
        assetsArchived = false;
        $("sbomResult").classList.add("hidden");
        $("projectSbomResult").classList.add("hidden");
        $("findProject").classList.add("hidden");
        clearAssetFilter();
        findRequest++;
        historyRequest++;
        historyOlder = null;
        scansRunning = 0;
        if (section !== "findings") {
            $("findingsTableWrap").classList.add("hidden");
            $("findPager").classList.add("hidden");
        }
        if (section !== "history") {
            historyLines = [];
            $("historyList").innerHTML = "";
        }
        if (section !== "team") {
            ["teamMembers", "teamInvitations", "teamTokens"].forEach((id) => ($(id).innerHTML = ""));
        }
    }

    // Back to the personal team: this one was left, deleted, or left us.
    function leaveView(notice) {
        const personal = teams.find((t) => t.personal);
        if (!personal || team === personal) return;
        teams = teams.filter((t) => t !== team);
        closePanel({ force: true });
        openTeam(personal.id, { notice });
    }

    // --- Invitation link: #invite=<token> ---
    async function openInviteLink() {
        const match = location.hash.match(/^#invite=([A-Za-z0-9_-]+)$/);
        if (match) {
            history.replaceState(null, "", location.pathname + location.search);
            sessionStorage.setItem(INVITE_KEY, match[1]);
        } else if (token()) {
            return false;
        }
        const text = sessionStorage.getItem(INVITE_KEY);
        if (!text) return false;
        const res = await fetch("/auth/invitation", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ token: text }),
        }).catch(() => null);
        const data = res ? await res.json().catch(() => ({})) : {};
        if (!res || !res.ok) {
            sessionStorage.removeItem(INVITE_KEY);
            const why = errorText(data, "Could not open the invitation");
            if (token()) sessionStorage.setItem(NOTICE_KEY, why);
            else {
                $("loginError").textContent = why;
                $("loginError").classList.remove("hidden");
            }
            return false;
        }
        const what = `the team "${data.team_name}" as ${ROLES[data.role].toLowerCase()}`;
        if (token()) {
            const mine = isMe(data.email);
            const agreed = confirm(
                mine ? `Join ${what}?` : `This invitation to ${what} is for ${data.email}. Sign out and continue?`
            );
            if (!agreed) sessionStorage.removeItem(INVITE_KEY);
            if (!agreed || mine) return false;
            await logout();
        }
        invite = data;
        await registrationChecked;
        document.querySelector(".auth-toggle").classList.toggle("hidden", !data.can_sign_up);
        setAuthMode(data.can_sign_up && data.has_account === false ? "register" : "login");
        showAuthCard("loginForm");
        showCardMessage("loginNotice", `You are invited to ${what}. Continue as ${data.email}.`, true);
        return true;
    }

    // Signed in with an invitation waiting: join, and open its team.
    async function joinInvited() {
        const text = sessionStorage.getItem(INVITE_KEY);
        if (!text || !token()) return;
        sessionStorage.removeItem(INVITE_KEY);
        // Signing up with it has joined already.
        let joined = invite && teams.find((t) => t.id === invite.team_id);
        invite = null;
        if (!joined) {
            const res = await apiFetch("/invitations/accept", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ token: text }),
            }).catch(() => null);
            const data = res ? await res.json().catch(() => ({})) : {};
            if (!res || !res.ok) {
                sessionStorage.setItem(NOTICE_KEY, errorText(data, "Could not accept the invitation"));
                return;
            }
            joined = data;
        }
        await rememberTeam(joined.id);
        sessionStorage.setItem(NOTICE_KEY, `You are in the team "${joined.name}".`);
        await loadTeams();
    }

    // --- New team, rename ---
    let renaming = false;
    function openTeamModal(rename) {
        setTeamMenu(false);
        renaming = rename;
        $("teamForm").reset();
        $("teamFormMsg").className = "hidden";
        $("teamSubmit").disabled = false;
        $("teamModalTitle").textContent = rename ? "Rename team" : "New team";
        $("teamModalHint").classList.toggle("hidden", rename);
        $("teamSubmit").textContent = rename ? "Save" : "Create team";
        if (rename) $("teamFormName").value = team.name;
        $("teamModal").classList.remove("hidden");
        $("teamFormName").focus();
    }

    function closeTeamModal() {
        $("teamModal").classList.add("hidden");
    }

    async function submitTeam(event) {
        event.preventDefault();
        $("teamSubmit").disabled = true;
        const res = await sendTeam(renaming ? "PATCH" : "POST", renaming ? teamPath() : "/teams", {
            name: $("teamFormName").value,
        });
        $("teamSubmit").disabled = false;
        if (!res.ok) {
            showCardMessage("teamFormMsg", res.error || "Could not save the team.", false);
            return;
        }
        closeTeamModal();
        if (!renaming) {
            await loadTeams();
            openTeam(res.data.id, { section: "team", notice: `Team "${res.data.name}" created: invite its members.` });
            return;
        }
        await loadTeams();
        renderTeamSwitch();
        loadTeam();
    }

    // --- Team page ---
    const teamPath = (rest = "") => "/teams/" + encodeURIComponent(team.id) + rest;

    // {ok, data, error} of a request that changes something.
    async function sendTeam(method, url, body) {
        const res = await apiFetch(url, {
            method,
            headers: { "Content-Type": "application/json" },
            ...(body ? { body: JSON.stringify(body) } : {}),
        }).catch(() => null);
        const data = res ? await res.json().catch(() => ({})) : {};
        return { ok: Boolean(res && res.ok), data, error: errorText(data, "") };
    }

    async function getTeam(rest) {
        const res = await apiFetch(teamPath(rest)).catch(() => null);
        return res && res.ok ? res.json().catch(() => null) : null;
    }

    // As the server's Role.may_manage: only owners make, or unmake, owners.
    const mayManage = (role) => can("team:members") && (team.role === "owner" || role !== "owner");

    function roleOptions(selected) {
        return Object.entries(ROLES)
            .filter(([role]) => mayManage(role))
            .map(([role, text]) => `<option value="${role}"${role === selected ? " selected" : ""}>${text}</option>`)
            .join("");
    }

    async function loadTeam() {
        $("teamName").textContent = team.name;
        $("teamRole").textContent = ROLES[team.role];
        const mine = teamSwitches;
        const manages = can("team:members");
        if (manages && !$("inviteRole").options.length) $("inviteRole").innerHTML = roleOptions("viewer");
        const [members, invitations, tokens] = await Promise.all([
            getTeam("/members"),
            manages ? getTeam("/invitations") : { invitations: [] },
            manages ? getTeam("/tokens") : { tokens: [] },
        ]);
        if (mine !== teamSwitches) return;
        const loaded = members && invitations && tokens;
        $("teamError").classList.toggle("hidden", Boolean(loaded));
        if (!loaded) return;
        $("teamMembers").innerHTML = members.members
            .map((m) => {
                const me = isMe(m.email);
                const role = mayManage(m.role)
                    ? `<select class="input-sm" data-role="${esc(m.user_id)}" data-current="${esc(m.role)}" aria-label="Role of ${esc(m.email)}">${roleOptions(m.role)}</select>`
                    : `<span class="pill pill--cpe">${ROLES[m.role]}</span>`;
                const remove =
                    mayManage(m.role) && !me
                        ? `<button type="button" class="btn btn--sm" data-remove="${esc(m.user_id)}" data-name="${esc(m.email)}">Remove</button>`
                        : "";
                return personRow(
                    `<strong>${esc(m.username)}</strong>${me ? ' <span class="muted">(you)</span>' : ""}`,
                    `${esc(m.email)} \u00b7 joined ${formatDate(m.joined_at)}`,
                    role + remove
                );
            })
            .join("");
        $("teamInvitations").innerHTML =
            invitations.invitations
                .map((i) =>
                    personRow(
                        `<strong>${esc(i.email)}</strong> <span class="pill pill--cpe">${ROLES[i.role]}</span>`,
                        `expires ${formatDate(i.expires_at)}`,
                        mayManage(i.role)
                            ? `<button type="button" class="btn btn--sm" data-uninvite="${esc(i.id)}">Revoke</button>`
                            : ""
                    )
                )
                .join("") || '<li class="muted">Nobody is waiting to join.</li>';
        $("teamTokens").innerHTML =
            tokens.tokens
                .map((t) => {
                    const used = t.last_used_at ? `last used ${formatDate(t.last_used_at)}` : "never used";
                    const expired = new Date(t.expires_at) <= new Date();
                    return personRow(
                        `<strong>${esc(t.name)}</strong> <span class="muted">${esc(t.user_email)}</span>`,
                        `${tokenCan(t)}<br>${expired ? "expired" : "expires"} ${formatDate(t.expires_at)} \u00b7 ${used}`,
                        `<button type="button" class="btn btn--sm" data-team-token="${esc(t.id)}" data-name="${esc(t.name)}">Revoke</button>`
                    );
                })
                .join("") || '<li class="muted">No API tokens for this team.</li>';
    }

    const personRow = (who, meta, actions) =>
        `<li class="person"><div class="person__who">${who}<div class="person__meta">${meta}</div></div><div class="person__actions">${actions}</div></li>`;

    async function changeRole(select) {
        const path = teamPath("/members/" + encodeURIComponent(select.dataset.role));
        const res = await sendTeam("PATCH", path, { role: select.value });
        if (!res.ok) {
            select.value = select.dataset.current;
            showToast(res.error || "Could not change the role.", { error: true });
            return;
        }
        showToast(`${res.data.email} is now ${ROLES[res.data.role].toLowerCase()}.`);
        if (isMe(res.data.email)) {
            await loadTeams();
            renderTeamSwitch();
            $("inviteRole").innerHTML = "";
        }
        loadTeam();
    }

    // Remove, revoke: ask, delete, reload the page's lists.
    async function deleteFromTeam(button, path, question) {
        if (question && !confirm(question)) return;
        button.disabled = true;
        const res = await sendTeam("DELETE", teamPath(path));
        button.disabled = false;
        if (!res.ok) showToast(res.error || "Could not do it.", { error: true });
        loadTeam();
    }

    async function sendInvite(event) {
        event.preventDefault();
        $("inviteNew").classList.add("hidden");
        $("inviteMsg").className = "hidden";
        $("inviteSubmit").disabled = true;
        const email = $("inviteEmail").value.trim();
        const res = await sendTeam("POST", teamPath("/invitations"), { email, role: $("inviteRole").value });
        $("inviteSubmit").disabled = false;
        if (!res.ok) {
            showCardMessage("inviteMsg", res.error || "Could not send the invitation.", false);
            return;
        }
        $("inviteEmail").value = "";
        if (res.data.link) {
            $("inviteLink").value = new URL(res.data.link, location.origin).href;
            $("inviteNew").classList.remove("hidden");
            $("inviteLink").select();
        } else {
            showCardMessage("inviteMsg", `Invitation sent to ${email}.`, true);
        }
        loadTeam();
    }

    async function leaveTeam() {
        if (!confirm(`Leave the team "${team.name}"? Your API tokens for it stop working.`)) return;
        const me = teamMemberId();
        const res = await sendTeam("DELETE", teamPath("/members/" + encodeURIComponent(me)));
        if (res.ok) leaveView(`You left the team "${team.name}".`);
        else showToast(res.error || "Could not leave the team.", { error: true });
    }

    // The personal team has its user's id.
    const teamMemberId = () => teams.find((t) => t.personal).id;

    async function deleteTeam() {
        const typed = prompt(
            `This deletes the team, its assets, their vulnerabilities and triage, for every member. Type its name to confirm: ${team.name}`
        );
        if (typed === null) return;
        if (typed.trim() !== team.name) {
            showToast("The name does not match: nothing was deleted.", { error: true });
            return;
        }
        const res = await sendTeam("DELETE", teamPath());
        if (res.ok) leaveView(`Team "${team.name}" deleted.`);
        else showToast(res.error || "Could not delete the team.", { error: true });
    }

    // A tooltip near the window's edge opens away from it, so it stays in view.
    // 240px is the tooltip's max-width in app.css.
    function placeTip(event) {
        const el = event.target instanceof Element && event.target.closest("[data-tip]");
        if (!el) return;
        const r = el.getBoundingClientRect();
        const centre = r.left + r.width / 2;
        const half = 120 + 8;
        el.toggleAttribute("data-tip-end", centre + half > document.documentElement.clientWidth);
        el.toggleAttribute("data-tip-start", !el.hasAttribute("data-tip-end") && centre - half < 0);
    }
    document.addEventListener("pointerover", placeTip);
    document.addEventListener("focusin", placeTip);

    // The running version, shown at the foot of the sidebar.
    async function loadVersion() {
        const res = await fetch("/health").catch(() => null);
        if (!res || !res.ok) return;
        const { version } = await res.json();
        if (version) $("appVersion").textContent = "v" + version;
    }

    // Single sign-on accounts have no password: no "Change password", and they
    // confirm deletion by typing their email instead.
    let hasPassword = true;
    // Of the instance, whatever the role in the current team.
    let isAdmin = false;
    async function loadProfile() {
        const res = await apiFetch("/user").catch(() => null);
        if (!res || !res.ok) return;
        const profile = await res.json();
        isAdmin = profile.admin === true;
        $("claimAdminBtn").classList.toggle("hidden", !profile.may_become_admin);
        renderAdmin();
        saveShell();
        hasTwoFactor = profile.two_factor === true;
        twoFactorRequired = profile.two_factor_required === true;
        mustSetUp = twoFactorRequired && !hasTwoFactor;
        hasPassword = profile.has_password !== false;
        $("pwdBtn").classList.toggle("hidden", !hasPassword);
        $("deletePasswordField").classList.toggle("hidden", !hasPassword);
        $("deletePassword").required = hasPassword;
        $("deleteEmailField").classList.toggle("hidden", hasPassword);
        $("deleteEmail").required = !hasPassword;
    }

    function initials(email) {
        const name = (email.split("@")[0] || "?").replace(/[^a-zA-Z]/g, "");
        return (name.charAt(0) || "?").toUpperCase();
    }

    function toggleUserMenu(event) {
        event.stopPropagation();
        $("userMenu").classList.toggle("hidden");
    }

    // --- Navigation drawer (below 900px) ------------------------------------
    function setNavOpen(open) {
        $("appView").classList.toggle("nav-open", open);
        $("navToggle").setAttribute("aria-expanded", String(open));
        $("navToggle").setAttribute("aria-label", open ? "Close menu" : "Open menu");
        if (open) {
            const active = document.querySelector(".nav__item.is-active");
            if (active) active.focus();
        }
    }
    const navIsOpen = () => $("appView").classList.contains("nav-open");

    // --- The URL: the section shown and the vulnerability list's filters ---
    // #/overview, #/assets, #/findings?q=&severity=&status=&suppressed=1
    // &asset=<id>&project=<id>&sort=&order=&page=, #/projects?id=, #/assets?view=archived,
    // #/history?kind=. Back and forward move between views, and
    // a copied link opens the same list. (#oidc=, #verify=, #reset= and #invite=
    // are read and removed before this runs.)
    const SECTIONS = ["overview", "assets", "projects", "findings", "history", "team", "admin"];
    let currentSection = null;
    // The next URL change replaces the entry instead of adding one.
    let replaceRoute = false;

    function routeHash() {
        if (currentSection === "history") return "#/history" + (historyKind ? "?kind=" + historyKind : "");
        if (currentSection === "projects") return "#/projects" + (projectId ? "?id=" + projectId : "");
        if (currentSection === "assets") return "#/assets" + (assetsArchived ? "?view=archived" : "");
        if (currentSection !== "findings") return "#/" + currentSection;
        const p = new URLSearchParams();
        const q = ($("findSearch").value || "").trim();
        if (q) p.set("q", q);
        if ($("findSeverity").value) p.set("severity", $("findSeverity").value);
        if ($("findStatus").value) p.set("status", $("findStatus").value);
        if (suppressedChoice && !suppressedStatusChosen()) p.set("suppressed", "1");
        if (findState.asset) p.set("asset", findState.asset.id);
        if (findState.project) p.set("project", findState.project);
        if (findState.sort) {
            p.set("sort", findState.sort);
            p.set("order", findState.order);
        }
        const page = Math.floor(findState.offset / FIND_PAGE) + 1;
        if (page > 1) p.set("page", String(page));
        const query = p.toString();
        return "#/findings" + (query ? "?" + query : "");
    }

    function writeRoute() {
        const replace = replaceRoute;
        replaceRoute = false;
        if (!currentSection) return;
        const hash = routeHash();
        if (location.hash === hash) return;
        history[replace ? "replaceState" : "pushState"](null, "", location.pathname + location.search + hash);
    }

    function readRoute() {
        const match = location.hash.match(/^#\/([a-z]+)(?:\?(.*))?$/);
        if (!match || !SECTIONS.includes(match[1])) return null;
        if (match[1] === "team" && !inSharedTeam()) return null;
        if (match[1] === "admin" && !isAdmin) return null;
        return { section: match[1], params: new URLSearchParams(match[2] || "") };
    }

    // A value the select offers, else none: a hand-edited URL cannot break the list.
    function optionOr(select, value) {
        return [...$(select).options].some((o) => o.value === value) ? value : "";
    }

    const uuidOr = (value) => (/^[0-9a-f-]{36}$/i.test(value || "") ? value : null);

    // The URL is already the one wanted: the entry is replaced, never added.
    function applyRoute(route) {
        // Unsaved changes in the panel, kept: put the URL back on this view.
        if (!closePanel()) {
            history.pushState(null, "", location.pathname + location.search + routeHash());
            return;
        }
        if (route.section === "findings") {
            const p = route.params;
            clearTimeout(findSearchTimer);
            $("findSearch").value = (p.get("q") || "").slice(0, 100);
            $("findSeverity").value = optionOr("findSeverity", p.get("severity") || "");
            $("findStatus").value = optionOr("findStatus", p.get("status") || "");
            suppressedChoice = p.get("suppressed") === "1";
            syncSuppressedToggle();
            const asset = p.get("asset");
            const known = asset && assets.find((a) => String(a.id) === asset);
            findState.asset = /^[0-9a-f-]{36}$/i.test(asset || "")
                ? { id: asset, label: known ? assetLabel(known.name, known.version) : "\u2026" }
                : null;
            if (findState.asset && !known) resolveAssetLabel(findState.asset);
            findState.project = uuidOr(p.get("project"));
            const sortable = [...document.querySelectorAll("th[data-sort]")].map((th) => th.dataset.sort);
            findState.sort = sortable.includes(p.get("sort")) ? p.get("sort") : null;
            findState.order = p.get("order") === "asc" ? "asc" : "desc";
            const page = parseInt(p.get("page") || "1", 10);
            findState.offset = page > 1 && page < 100000 ? (page - 1) * FIND_PAGE : 0;
        }
        if (route.section === "projects") projectId = uuidOr(route.params.get("id"));
        if (route.section === "assets") assetsArchived = route.params.get("view") === "archived";
        if (route.section === "history") {
            const kind = route.params.get("kind") || "";
            historyKind = HISTORY_KINDS.includes(kind) ? kind : "";
        }
        // Normalises the URL in place (an invalid value dropped, say).
        showSection(route.section, { replace: true });
    }

    // The chip of an asset opened from a link: its name, asked for.
    async function resolveAssetLabel(target) {
        const res = await apiFetch("/assets/" + encodeURIComponent(target.id)).catch(() => null);
        if (findState.asset !== target) return;
        if (res && res.ok) {
            const a = await res.json();
            target.label = assetLabel(a.name, a.version);
        } else {
            target.label = "unknown asset";
        }
        renderAssetChip();
    }

    window.addEventListener("popstate", () => {
        if ($("appView").classList.contains("hidden")) return;
        const route = readRoute();
        if (route) applyRoute(route);
    });

    // --- Section routing ---------------------------------------------------
    // replace: the URL entry is replaced, not added (first load, back/forward).
    // keep: what it shows stays until the new data arrives. Resolves once loaded.
    function showSection(name, { replace = false, keep = false } = {}) {
        if (!closePanel()) return;
        currentSection = name;
        // A project still loading must not put its name on another section.
        projectRequest++;
        if (replace) replaceRoute = true;
        // findings writes its URL once the filters are applied, in loadFindings.
        if (name !== "findings") writeRoute();
        if (navIsOpen()) {
            setNavOpen(false);
            $("navToggle").focus();
        }
        document
            .querySelectorAll(".nav__item")
            .forEach((n) => n.classList.toggle("is-active", n.dataset.section === (name === "history" ? "overview" : name)));
        document
            .querySelectorAll(".section")
            .forEach((s) => s.classList.add("hidden"));
        $("section-" + name).classList.remove("hidden");
        $("sectionTitle").textContent = SECTION_TITLES[name] || name;
        if (name === "overview") return loadOverview(false, { keep });
        if (name === "assets") return loadAssets({ keep });
        if (name === "projects") return loadProjects({ keep });
        if (name === "findings") {
            loadProjectOptions();
            return loadFindings();
        }
        if (name === "history") return loadChanges();
        if (name === "team") {
            $("inviteLink").value = "";
            $("inviteNew").classList.add("hidden");
            return loadTeam();
        }
        return loadAdmins();
    }

    // --- Administration ------------------------------------------------------
    const STATUS_PILLS = {
        ok: ["OK", "ok"],
        problem: ["Problem", "problem"],
        off: ["Off", "off"],
        unknown: ["Not seen yet", "off"],
    };

    async function loadStatus() {
        const res = await apiFetch("/admin/status").catch(() => null);
        const data = res && res.ok ? await res.json().catch(() => null) : null;
        $("statusCard").classList.toggle("hidden", !data);
        if (!data) return false;
        $("statusList").innerHTML = data.services
            .map((s) => {
                const [label, look] = STATUS_PILLS[s.state];
                const seen = s.last_ok_at
                    ? ` \u00b7 last worked ${new Date(s.last_ok_at).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}`
                    : "";
                return personRow(
                    `<strong>${esc(s.name)}</strong>`,
                    esc(s.detail + seen),
                    `<span class="pill pill--${look}">${label}</span>`
                );
            })
            .join("");
        return true;
    }

    async function loadAdmins() {
        $("adminLocked").classList.toggle("hidden", hasTwoFactor);
        $("adminCard").classList.toggle("hidden", !hasTwoFactor);
        $("resetCard").classList.toggle("hidden", !hasTwoFactor);
        $("adminError").classList.add("hidden");
        $("statusCard").classList.add("hidden");
        if (!hasTwoFactor) return;
        const [res, hasStatus] = await Promise.all([apiFetch("/admin/admins").catch(() => null), loadStatus()]);
        const data = res && res.ok ? await res.json().catch(() => null) : null;
        $("adminError").classList.toggle("hidden", Boolean(data) && hasStatus);
        if (!data) return;
        $("adminUsers").innerHTML = data.admins
            .map((u) =>
                personRow(
                    `<strong>${esc(u.username)}</strong>${isMe(u.email) ? ' <span class="muted">(you)</span>' : ""}`,
                    esc(u.email),
                    data.admins.length > 1
                        ? `<button type="button" class="btn btn--sm" data-account="${esc(u.id)}" data-email="${esc(u.email)}">Remove admin</button>`
                        : ""
                )
            )
            .join("");
    }

    // Each change needs the password and a code: of the authenticator app, or
    // emailed on opening to who becomes an admin because the server names them.
    let adminChange = null;

    function openAdminChange(change) {
        adminChange = change;
        const { action, email } = change;
        $("adminForm").reset();
        $("adminMsg").className = "hidden";
        $("adminTitle").textContent = { claim: "Become instance admin", add: "Add an instance admin", remove: "Remove an instance admin", reset: "Reset two-step sign-in" }[action];
        $("adminSubmit").textContent = { claim: "Become admin", add: "Add admin", remove: "Remove admin", reset: "Reset" }[action];
        $("adminText").textContent = {
            claim: "Whoever runs this server named your address as an instance admin. Confirm that it is yours.",
            add: `${email} will choose the other admins, you included. First check with them that this account is theirs.`,
            remove: isMe(email)
                ? "You stop being an instance admin."
                : `${email} will no longer be an instance admin.`,
            reset: `${email} will be signed out everywhere, and will sign in with the password alone until they set it up again. They are told by email.`,
        }[action];
        $("adminPasswordField").classList.toggle("hidden", !hasPassword);
        $("adminPassword").required = hasPassword;
        $("adminModal").classList.remove("hidden");
        $(hasPassword ? "adminPassword" : "adminCode").focus();
        const emailed = action === "claim";
        $("adminCodeLabel").textContent = emailed ? "Code from the email" : "Code from your authenticator app";
        $("adminResend").classList.toggle("hidden", !emailed);
        $("adminCodeHint").textContent = "";
        if (emailed) sendAdminCode();
    }

    async function sendAdminCode() {
        $("adminCodeHint").textContent = "Sending it…";
        const res = await sendTeam("POST", "/user/admin/code");
        $("adminCodeHint").textContent = res.ok
            ? `${res.data.message}. It works once, for 10 minutes.`
            : res.error || "Could not send the code.";
    }

    function closeAdminChange() {
        $("adminForm").reset();
        $("adminModal").classList.add("hidden");
    }

    async function changeAdmin(event) {
        event.preventDefault();
        const { action, account, email } = adminChange;
        const url = {
            claim: "/user/admin",
            add: "/admin/admins",
            remove: `/admin/admins/${encodeURIComponent(account)}/remove`,
            reset: "/admin/two-factor/reset",
        }[action];
        $("adminSubmit").disabled = true;
        const res = await sendTeam("POST", url, {
            code: $("adminCode").value,
            ...(hasPassword ? { password: $("adminPassword").value } : {}),
            ...(action === "add" || action === "reset" ? { email } : {}),
        });
        $("adminSubmit").disabled = false;
        if (!res.ok) {
            $("adminMsg").className = "alert--error";
            $("adminMsg").textContent = res.error || "Could not change the admin.";
            return;
        }
        closeAdminChange();
        $("adminAdd").reset();
        $("resetAdd").reset();
        if (action === "reset") {
            showToast(`${res.data.message}.`);
            return;
        }
        showToast(
            action === "claim"
                ? "You are now an instance admin."
                : `${email} is ${action === "add" ? "now" : "no longer"} an instance admin.`
        );
        if (action === "claim" || isMe(email)) await loadProfile();
        if (isAdmin) showSection("admin");
        else showSection("overview", { replace: true });
    }

    // --- Scans under way ----------------------------------------------------
    // New assets are scanned in the background, usually within seconds: the page
    // shown reloads by itself as each scan ends. If none ends for two minutes
    // (no worker running, say), it stops asking.
    const SCAN_CHECK_MS = 2000;
    const SCAN_CHECKS = 60;
    const scanWatch = { timer: null, waiting: 0, checks: 0 };

    // Told by each list how many assets have never been scanned.
    function watchScans(waiting) {
        clearTimeout(scanWatch.timer);
        if (waiting !== scanWatch.waiting) scanWatch.checks = 0;
        scanWatch.waiting = waiting;
        if (scansUnderWay()) scanWatch.timer = setTimeout(checkScans, SCAN_CHECK_MS);
    }

    const scansUnderWay = () => scanWatch.waiting > 0 && scanWatch.checks < SCAN_CHECKS;

    function scanText() {
        const n = scanWatch.waiting;
        if (!n) return "";
        if (scansUnderWay()) return `Scanning ${plural(n, "asset", "assets")}\u2026`;
        return `${plural(n, "asset", "assets")} not scanned yet${can("scan:run") ? " \u2014 use Rescan to check" : ""}.`;
    }

    async function checkScans() {
        // Any other page loads its data, and calls watchScans, when it opens.
        if (!["overview", "assets", "projects", "findings"].includes(currentSection) || !token()) return;
        if (!document.hidden) {
            scanWatch.checks++;
            const res = await apiFetch("/findings?include_suppressed=false&limit=0").catch(() => null);
            const data = res && res.ok ? await res.json().catch(() => null) : null;
            if (data && data.unscanned_assets !== scanWatch.waiting) {
                if (currentSection === "overview") loadOverview(false, { quiet: true });
                else if (currentSection === "assets") loadAssets({ keep: true });
                else if (currentSection === "projects") loadProjects({ keep: true });
                else if (currentSection === "findings") loadFindings();
                return;
            }
        }
        watchScans(scanWatch.waiting);
        if (!scansUnderWay()) showScanText();
    }

    function showScanText() {
        $("overviewScan").textContent = scanText();
        $("overviewScan").classList.toggle("hidden", !scanWatch.waiting);
        if (currentSection === "assets") renderAssets();
        if (currentSection === "findings" && lastScanInfo) renderScanInfo(...lastScanInfo);
    }

    // --- Overview ----------------------------------------------------------
    // The open findings to look at first, in the API's default order:
    // exploited (KEV), then severity, exploit probability and recency.
    const URGENT_COUNT = 8;
    let urgentFindings = [];

    async function fetchUrgent() {
        const res = await apiFetch(`/findings?status=open&limit=${URGENT_COUNT}`).catch(() => null);
        if (!res || !res.ok) return null;
        return (await res.json()).findings || [];
    }

    // What changed in the last week, by day in the user's time zone.
    const CHANGES_SHOWN = 8;

    async function fetchChanges(params) {
        const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
        const res = await apiFetch("/changes?" + new URLSearchParams({ ...params, tz })).catch(() => null);
        return res && res.ok ? res.json().catch(() => null) : null;
    }

    const plural = (n, one, many) => `${formatCount(n)} ${n === 1 ? one : many}`;

    const PROJECT_CHANGES = {
        "project.created": (n) => `${formatCount(n)} projects created`,
        "project.renamed": (n) => `${formatCount(n)} projects renamed`,
        "project.imported": (n) => `${formatCount(n)} project SBOMs imported`,
        "project.deleted": (n) => `${formatCount(n)} projects deleted`,
    };

    // [mark, tone, text, link] of one change.
    function changeView(c) {
        const vulns = (what) => plural(c.count, `${what} vulnerability`, `${what} vulnerabilities`);
        const list = c.asset_deleted
            ? ""
            : c.asset_id
            ? "#/findings?" + new URLSearchParams({ asset: c.asset_id })
            : c.asset_name ? "" : "#/findings";
        const cve =
            c.cve_id && c.asset_id && !c.asset_deleted
                ? "#/findings?" + new URLSearchParams({ q: c.cve_id, suppressed: "1", asset: c.asset_id })
                : "";
        const assets = (what) => (c.assets === 1 ? `Asset ${what}` : `${formatCount(c.assets)} assets ${what}`);
        switch (c.action) {
            case "finding.detected":
                return ["\u25b2", "up", vulns("new"), list];
            case "finding.reopened":
                return ["\u25b2", "up", `${plural(c.count, "vulnerability", "vulnerabilities")} found again`, list];
            case "finding.resolved":
                return ["\u25bc", "down", `${plural(c.count, "vulnerability", "vulnerabilities")} resolved`, ""];
            case "finding.escalated":
                return c.cve_id
                    ? ["!", "up", historyText(c), cve]
                    : ["!", "up", `${plural(c.count, "vulnerability", "vulnerabilities")} became more serious`, list];
            case "finding.notes_changed":
                return c.cve_id
                    ? ["\u270e", "", historyText(c), cve]
                    : ["\u270e", "", plural(c.count, "note changed", "notes changed"), ""];
            case "finding.status_changed":
                return c.cve_id
                    ? ["\u270e", "", historyText(c), cve]
                    : ["\u270e", "", plural(c.count, "triage decision", "triage decisions"), ""];
            case "asset.created":
                return ["+", "", assets("added"), c.asset_deleted ? "" : "#/assets"];
            case "asset.deleted":
                return ["\u2212", "", assets("deleted"), ""];
            case "asset.updated":
                return ["\u270e", "", assets("changed"), c.asset_deleted ? "" : "#/assets"];
            case "asset.archived":
                return ["\u2212", "", `${assets("archived")}: no project uses ${c.assets === 1 ? "it" : "them"}`, ""];
            case "asset.restored":
                return ["+", "", assets("tracked again"), c.asset_deleted ? "" : "#/assets"];
            case "project.created":
            case "project.renamed":
            case "project.imported":
            case "project.deleted":
                return ["\u2022", "", c.count > 1 ? PROJECT_CHANGES[c.action](c.count) : projectText(c), ""];
            default:
                return ["\u2022", "", c.count > 1 ? plural(c.count, "team change", "team changes") : teamText(c), ""];
        }
    }

    const personName = (email) => (isMe(email) ? "you" : esc(email));

    const namesActor = (action) => action === "team.member_joined" || action === "team.member_left";

    // What happened in the team itself, from one of its audit events.
    function teamText(event) {
        const d = event.details || {};
        const strong = (value) => `<strong>${esc(value)}</strong>`;
        const role = (value) => strong(ROLES[value] || value);
        const email = event.by || event.user_email;
        const who = isMe(email) ? "You" : strong(email);
        switch (event.action) {
            case "team.created":
                return `Team ${strong(d.name)} created`;
            case "team.renamed":
                return `Team renamed from ${strong(d.from)} to ${strong(d.to)}`;
            case "team.member_invited":
                return `${strong(d.email)} invited as ${role(d.role)}`;
            case "team.invitation_revoked":
                return `Invitation of ${strong(d.email)} revoked`;
            case "team.member_joined":
                return `${who} joined the team as ${role(d.role)}`;
            case "team.member_role_changed":
                return `${strong(d.email)} changed from ${role(d.from)} to ${role(d.to)}`;
            case "team.member_removed":
                return `${strong(d.email)} removed from the team`;
            case "team.member_left":
                return `${who} left the team`;
            case "team.notifications_changed":
                return "Chat channels changed";
            case "team.token_revoked":
                return `API token ${strong(d.name)} of ${strong(d.email)} revoked`;
            default:
                return esc(event.action);
        }
    }

    // opens: the line's place in historyLines, when it opens to list its events.
    function changeRow(c, opens = null) {
        const [mark, tone, text, href] = changeView(c);
        const about = [
            c.cve_id ? `<span class="mono">${esc(c.cve_id)}</span>` : "",
            c.asset_name ? esc(c.asset_name) : c.assets > 1 && c.action.startsWith("finding.") ? `on ${formatCount(c.assets)} assets` : "",
        ].filter(Boolean).join(" \u00b7 ");
        const note = (c.details || {}).notes;
        const by = inSharedTeam() && c.by && !namesActor(c.action) ? ` <span class="change__about">by ${personName(c.by)}</span>` : "";
        const time = new Date(c.at).toLocaleTimeString(undefined, { timeStyle: "short" });
        const inner = `<span class="change__mark${tone ? ` change__mark--${tone}` : ""}" aria-hidden="true">${mark}</span>
            <span class="change__text">${text}${c.critical ? ` <span class="badge-sev sev-critical">${formatCount(c.critical)} CRITICAL</span>` : ""}${about ? ` <span class="change__about">${about}</span>` : ""}${by}${note ? `<span class="change__note">${esc(note)}</span>` : ""}</span>
            <time class="change__time" datetime="${esc(c.at)}">${esc(time)}</time>`;
        if (opens !== null) {
            const id = `changeEvents${opens}`;
            return `<li><button type="button" class="change change--link change--opens" data-change="${opens}" aria-expanded="false" aria-controls="${id}">${inner}<span class="change__chevron">${CHEVRON_SVG}</span></button><ul id="${id}" class="change-events hidden"></ul></li>`;
        }
        return href
            ? `<li><a class="change change--link" href="${esc(href)}">${inner}</a></li>`
            : `<li><div class="change">${inner}</div></li>`;
    }

    function dayLabel(iso) {
        const day = new Date(iso + "T00:00");
        const today = new Date();
        today.setHours(0, 0, 0, 0);
        const ago = Math.round((today - day) / 86400000);
        if (ago === 0) return "Today";
        if (ago === 1) return "Yesterday";
        return day.toLocaleDateString(undefined, { weekday: "long", day: "numeric", month: "long" });
    }

    function renderChanges(data) {
        // Notes alone are left to the history.
        const days =
            data &&
            data.days
                .map((d) => ({ ...d, changes: d.changes.filter((c) => c.action !== "finding.notes_changed") }))
                .filter((d) => d.changes.length);
        const box = $("changesList");
        $("changesMore").textContent = "";
        if (!days || !days.length) {
            box.innerHTML = `<p class="urgent__empty">${days ? "Nothing changed in the last 7 days." : "Could not load what changed."}</p>`;
            return;
        }
        let room = CHANGES_SHOWN;
        let hidden = 0;
        box.innerHTML = days
            .map((day) => {
                const shown = day.changes.slice(0, room);
                room -= shown.length;
                hidden += day.changes.length - shown.length;
                if (!shown.length) return "";
                return `<h3 class="changes__day">${esc(dayLabel(day.date))}</h3><ul class="changes">${shown.map((c) => changeRow(c)).join("")}</ul>`;
            })
            .join("");
        if (hidden) $("changesMore").textContent = `and ${plural(hidden, "earlier change", "earlier changes")} this week`;
    }

    // Status counts with the closed findings (fixed, false positive, accepted
    // risk) too: the summary above leaves them out, as the lists do.
    async function fetchTriage() {
        const res = await apiFetch("/findings?include_suppressed=true&limit=0").catch(() => null);
        if (!res || !res.ok) return null;
        return (await res.json()).by_status || {};
    }

    const TRIAGE_ORDER = ["open", "acknowledged", "fixed", "false_positive", "accepted_risk"];
    const TRIAGE_CLOSED = new Set(["fixed", "false_positive", "accepted_risk"]);

    function renderTriage(byStatus) {
        const counts = TRIAGE_ORDER.map((k) => [k, byStatus[k] || 0]);
        const total = counts.reduce((sum, [, n]) => sum + n, 0);
        if (!total) {
            $("triageSummary").textContent = "No vulnerabilities to triage.";
            $("triageBar").innerHTML = "";
            $("triageLegend").innerHTML = "";
            return;
        }
        const pct = (n) => {
            const p = (n / total) * 100;
            return p > 0 && p < 1 ? "<1%" : Math.round(p) + "%";
        };
        const triaged = total - (byStatus.open || 0);
        $("triageSummary").innerHTML =
            `<strong>${pct(triaged)}</strong>triaged: ${formatCount(triaged)} of ${formatCount(total)} have a status`;
        const color = (k) => `var(--st-${k.replace("_", "-")})`;
        $("triageBar").innerHTML = counts
            .filter(([, n]) => n)
            .map(([k, n]) => `<span class="triage__seg" style="flex:${n};background:${color(k)}"></span>`)
            .join("");
        const row = ([k, n]) => `<li><button type="button" class="triage__row" data-status="${k}">
                <span class="triage__dot" style="background:${color(k)}"></span>
                <span>${esc(STATUS_LABELS[k] || k)}</span>
                <span class="triage__count">${formatCount(n)}</span>
                <span class="triage__pct">${pct(n)}</span>
            </button></li>`;
        const active = counts.filter(([k]) => !TRIAGE_CLOSED.has(k)).map(row).join("");
        const closed = counts.filter(([k]) => TRIAGE_CLOSED.has(k)).map(row).join("");
        $("triageLegend").innerHTML =
            active +
            '<li class="triage__group" aria-hidden="true">Closed &middot; hidden from the lists</li>' +
            closed;
    }

    // Opens the vulnerability list on one status, with the other filters cleared.
    function showFindingsWithStatus(status) {
        clearAssetFilter();
        $("findStatus").value = status;
        $("findSeverity").value = "";
        $("findSearch").value = "";
        syncSuppressedToggle();
        findState.sort = null;
        findState.offset = 0;
        showSection("findings");
    }

    // quiet: refresh in place (after a save in the panel), no loading state.
    async function loadOverview(force = false, { quiet = false, keep = false } = {}) {
        const mine = teamSwitches;
        const btn = $("overviewRefresh");
        if (btn) btn.classList.add("is-busy");
        if (!quiet && !keep) {
            $("overviewLoading").classList.remove("hidden");
            $("overviewError").classList.add("hidden");
            $("overviewGrid").classList.add("hidden");
        }
        // A failed request must not read as "0 vulnerabilities".
        let summary = null;
        let urgent = null;
        let triage = null;
        let changes = null;
        try {
            const url = "/findings?include_suppressed=false&limit=0";
            let res = await apiFetch(url + (force ? "&refresh=true" : ""));
            // Over the scan quota: still show the stored numbers.
            if (res.status === 429) res = await apiFetch(url);
            if (res.ok) summary = await res.json();
            // After the counts: a rescan (force) has refreshed the findings.
            if (summary) {
                [urgent, triage, changes] = await Promise.all([fetchUrgent(), fetchTriage(), fetchChanges({ days: 7 })]);
            }
        } catch (_) {
            /* shown as an error below */
        } finally {
            if (btn) btn.classList.remove("is-busy");
        }
        if (mine !== teamSwitches) return;
        $("overviewLoading").classList.add("hidden");
        if (!quiet) $("overviewError").classList.toggle("hidden", Boolean(summary));
        if (!summary) {
            if (keep) $("overviewGrid").classList.add("hidden");
            return;
        }
        renderOverview(summary);
        renderTriage(triage || summary.by_status || {});
        renderUrgent(urgent);
        renderChanges(changes);
        watchScans(summary.unscanned_assets);
        showScanText();
        $("overviewGrid").classList.remove("hidden");
    }

    function renderUrgent(list) {
        urgentFindings = list || [];
        const box = $("urgentList");
        if (!list) {
            box.innerHTML = '<li class="urgent__empty">Could not load the most urgent vulnerabilities.</li>';
        } else if (!list.length) {
            box.innerHTML = '<li class="urgent__empty">Nothing left to triage: every vulnerability has a status.</li>';
        } else {
            box.innerHTML = list
                .map((f, i) => {
                    const sevU = (f.severity || "UNKNOWN").toUpperCase();
                    const selected =
                        panelState && panelState.source === "urgent" && panelKey(f) === panelState.key;
                    return `<li><button type="button" class="urgent__row${selected ? " is-selected" : ""}" data-detail="${i}" data-index="${i}">
                        <span><span class="badge-sev ${SEV_CLASS[sevU] || "sev-unknown"}">${esc(sevU)}</span></span>
                        <span class="urgent__cve">${esc(f.cve_id)}</span>
                        <span>${f.kev ? '<span class="kev-badge">KEV</span>' : ""}</span>
                        <span class="urgent__asset">${esc(f.asset_name || "")}${f.asset_version ? ` <span class="muted">v${esc(f.asset_version)}</span>` : ""}</span>
                        <span class="urgent__epss">${f.epss != null ? `EPSS <strong>${epssText(f.epss)}</strong>` : ""}</span>
                        <span class="urgent__go">${CHEVRON_SVG}</span>
                    </button></li>`;
                })
                .join("");
        }
        syncPanel("urgent");
    }

    function refreshOverview() {
        loadOverview(true);
    }

    function renderOverview(summary) {
        const bySev = summary.by_severity || {};
        $("statFindings").textContent = formatCount(summary.total);
        $("statKev").textContent = formatCount(summary.kev);
        $("statCritHigh").textContent = formatCount((bySev.CRITICAL || 0) + (bySev.HIGH || 0));
        $("statAssets").textContent = formatCount(summary.total_assets);

        $("sevBars").innerHTML = severityBars(bySev);
    }

    function severityBars(bySev) {
        const sevTotal = Object.values(bySev).reduce((a, b) => a + b, 0) || 1;
        return (
            SEV_ORDER.filter((k) => bySev[k])
                .map((k) => {
                    const pct = Math.round((bySev[k] / sevTotal) * 100);
                    return `<div class="bar-row">
                        <span class="bar-row__label"><span class="badge-sev ${SEV_CLASS[k]}">${k}</span></span>
                        <span class="bar"><span class="bar__fill${k === "MEDIUM" ? " bar__fill--medium" : ""}" style="width:${pct}%;background:var(${SEV_VAR[k]})"></span></span>
                        <span class="bar-row__count">${formatCount(bySev[k])}</span>
                    </div>`;
                })
                .join("") || '<span class="muted">No vulnerabilities</span>'
        );
    }

    // --- Assets ------------------------------------------------------------
    let assets = [];
    let assetsArchived = false;
    const ASSET_PAGE = 100;
    const MAX_SBOM_BYTES = 5 * 1024 * 1024;

    // The API returns at most 100 assets per request.
    async function fetchAllAssets(filter = "") {
        const all = [];
        for (let offset = 0; ; offset += ASSET_PAGE) {
            const res = await apiFetch(`/assets/?limit=${ASSET_PAGE}&offset=${offset}${filter}`);
            if (!res.ok) return all;
            const page = await res.json();
            all.push(...page);
            if (page.length < ASSET_PAGE) return all;
        }
    }

    // Active findings per asset (count, KEV, worst severity); null if unknown.
    let exposureById = null;

    async function fetchExposure() {
        const res = await apiFetch("/assets/exposure").catch(() => null);
        if (!res || !res.ok) return null;
        const data = await res.json();
        return new Map((data.assets || []).map((e) => [String(e.asset_id), e]));
    }

    function assetLabel(name, version) {
        return (name || "") + (version ? ` v${version}` : "");
    }

    function exposureCell(a) {
        if (!exposureById) return '<span class="dash">\u2014</span>';
        const e = exposureById.get(String(a.id));
        // "None" is for what was checked.
        if (!e && !a.last_scanned_at) {
            return `<span class="exposure__none">${scansUnderWay() ? "Scanning\u2026" : "Not scanned yet"}</span>`;
        }
        if (!e) return '<span class="exposure__none">None</span>';
        const sevU = (e.worst || "UNKNOWN").toUpperCase();
        const what = e.total === 1 ? "1 vulnerability" : `${formatCount(e.total)} vulnerabilities`;
        return `<button type="button" class="exposure" data-findings="${esc(a.id)}" aria-label="${esc(what)} on ${esc(assetLabel(a.name, a.version))}, worst ${esc(sevU)}${e.kev ? `, ${e.kev} in KEV` : ""}">
            <span class="badge-sev ${SEV_CLASS[sevU] || "sev-unknown"}">${esc(sevU)}</span>
            <span class="exposure__count">${formatCount(e.total)}</span>
            ${e.kev ? `<span class="kev-badge">KEV ${formatCount(e.kev)}</span>` : ""}
        </button>`;
    }

    // The vulnerability list narrowed to one asset, other filters cleared.
    function showAssetFindings(id, label) {
        if (!closePanel()) return;
        clearAssetFilter();
        findState.asset = { id: String(id), label };
        $("findStatus").value = "";
        $("findSeverity").value = "";
        $("findSearch").value = "";
        syncSuppressedToggle();
        findState.sort = null;
        findState.offset = 0;
        showSection("findings");
    }

    // The project's too: both narrow the list to some assets.
    function clearAssetFilter() {
        findState.asset = null;
        findState.project = null;
        findState.offset = 0;
    }

    function renderAssetChip() {
        $("findAssetChip").classList.toggle("hidden", !findState.asset);
        $("findAssetName").textContent = findState.asset ? findState.asset.label : "";
    }

    async function loadAssets({ keep = false } = {}) {
        const mine = teamSwitches;
        if (!keep) {
            $("assetsLoading").classList.remove("hidden");
            $("assetsTableWrap").classList.add("hidden");
            $("assetsEmpty").classList.add("hidden");
        }
        const archived = assetsArchived;
        const [list, exposure] = await Promise.all([
            fetchAllAssets(archived ? "&archived=true" : ""),
            fetchExposure(),
        ]);
        if (mine !== teamSwitches || archived !== assetsArchived) return;
        assets = list;
        exposureById = exposure;
        $("assetsLoading").classList.add("hidden");
        watchScans(archived ? 0 : assets.filter((a) => !a.last_scanned_at).length);
        renderAssets();
    }

    function showSbomResult(ok, text) {
        const box = $(currentSection === "projects" ? "projectSbomResult" : "sbomResult");
        box.className = "section-note " + (ok ? "alert--ok" : "alert--error");
        box.textContent = text;
    }

    // What the import dialog is about: the file's text, and the team's projects.
    let sbomText = "";
    let sbomProjects = [];

    // The name the SBOM gives itself, to propose as the project's.
    function sbomOwnName(text) {
        try {
            const doc = JSON.parse(text);
            const name = doc.bomFormat ? doc.metadata?.component?.name : doc.name;
            return typeof name === "string" ? name.trim().slice(0, 100) : "";
        } catch (_) {
            return "";
        }
    }

    async function chooseSbom(event) {
        const file = event.target.files[0];
        event.target.value = "";
        if (!file) return;
        $("sbomResult").classList.add("hidden");
        $("projectSbomResult").classList.add("hidden");
        if (file.size > MAX_SBOM_BYTES) {
            showSbomResult(false, "The SBOM is larger than 5 MB.");
            return;
        }
        const [text, res] = await Promise.all([file.text(), apiFetch("/projects").catch(() => null)]);
        const data = res && res.ok ? await res.json().catch(() => null) : null;
        if (!data) {
            // Without the list the dialog could not say what will be replaced.
            showSbomResult(false, "Could not load your projects. Try again.");
            return;
        }
        sbomText = text;
        sbomProjects = data.projects;
        $("sbomFileName").textContent = file.name;
        // From a project's page, that one.
        const here = currentSection === "projects" && project;
        $("sbomProject").value = here ? here.name : sbomOwnName(text);
        $("sbomProjects").replaceChildren(
            ...sbomProjects.map((p) => {
                const option = document.createElement("option");
                option.value = p.name;
                return option;
            })
        );
        $("sbomFormError").classList.add("hidden");
        showSbomHint();
        $("sbomModal").classList.remove("hidden");
        $("sbomProject").focus();
    }

    function chosenProject() {
        const name = $("sbomProject").value.trim().toLowerCase();
        return sbomProjects.find((p) => p.name.toLowerCase() === name);
    }

    function showSbomHint() {
        const name = $("sbomProject").value.trim();
        const project = chosenProject();
        $("sbomProjectHint").textContent = project
            ? `Replaces what ${project.name} uses now (${plural(project.assets, "asset", "assets")}). Those no longer in the SBOM are archived, unless another project uses them or you added them yourself.`
            : name
            ? `Creates the project ${name}. Import its next SBOM here too, to keep it up to date.`
            : "Without a project the packages are only added: later imports will not remove them.";
        $("sbomSubmit").textContent = project ? "Update project" : "Import";
    }

    function closeSbomModal() {
        $("sbomModal").classList.add("hidden");
        sbomText = "";
    }

    async function importSbom(event) {
        event.preventDefault();
        const btn = $("sbomSubmit");
        if (btn.disabled) return;
        const project = $("sbomProject").value.trim();
        btn.disabled = true;
        btn.classList.add("is-busy");
        $("sbomFormError").classList.add("hidden");
        try {
            const query = project ? "?" + new URLSearchParams({ project }) : "";
            const res = await apiFetch("/assets/import-sbom" + query, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: sbomText,
            }).catch(() => null);
            const data = res ? await res.json().catch(() => ({})) : {};
            if (!res || !res.ok) {
                $("sbomFormError").textContent = errorText(data, "Import failed");
                $("sbomFormError").classList.remove("hidden");
                return;
            }
            closeSbomModal();
            showSbomResult(true, sbomSummary(data));
            if (currentSection === "projects") loadProjects({ keep: true });
            else if (currentSection === "assets") loadAssets({ keep: true });
        } finally {
            btn.disabled = false;
            btn.classList.remove("is-busy");
        }
    }

    function sbomSummary(data) {
        const list = (counts) =>
            counts.filter(([n]) => n).map(([n, what]) => `${formatCount(n)} ${what}`).join(", ");
        const kept = data.removed.length - data.archived.length;
        const done = list([
            [data.created, "added"],
            [data.restored.length, "tracked again"],
            [data.skipped_existing.length, "already tracked"],
            [data.archived.length, "archived"],
            [kept, "no longer used by it but still tracked"],
        ]);
        const skipped = list([
            [data.skipped_invalid.length, "with a name or version too long"],
            [data.unsupported.length, "without a supported package URL"],
        ]);
        const into = data.imported_into;
        return (
            (into ? `${into.name} now uses ${plural(into.assets, "asset", "assets")}: ` : "Assets: ") +
            (done || "none in this SBOM") +
            "." +
            (skipped ? ` Skipped: ${skipped}.` : "")
        );
    }

    // What happened to a project, from one of its audit events.
    function projectText(event) {
        const d = event.details || {};
        const strong = (value) => `<strong>${esc(value)}</strong>`;
        switch (event.action) {
            case "project.created":
                return `Project ${strong(d.name)} created`;
            case "project.renamed":
                return `Project renamed from ${strong(d.from)} to ${strong(d.to)}`;
            case "project.deleted":
                return `Project ${strong(d.name)} deleted`;
            case "project.imported": {
                const counts = [
                    d.added ? `${formatCount(d.added)} added` : "",
                    d.removed ? `${formatCount(d.removed)} removed` : "",
                ].filter(Boolean);
                return `SBOM of ${strong(d.name)} imported: ${counts.join(", ") || "nothing changed"}`;
            }
            default:
                return esc(event.action);
        }
    }

    // Links to the projects that use an asset.
    function projectPills(projects) {
        if (!projects || !projects.length) return '<span class="dash">\u2014</span>';
        return `<span class="pills">${projects.map((p) => `<a href="#/projects?id=${esc(p.id)}" class="pill pill--cpe" title="${esc(p.name)}">${esc(p.name)}</a>`).join("")}</span>`;
    }

    async function restoreAsset(button) {
        const asset = assets.find((a) => String(a.id) === button.dataset.restore);
        button.disabled = true;
        const res = await apiFetch(`/assets/${button.dataset.restore}/restore`, { method: "POST" }).catch(() => null);
        button.disabled = false;
        if (!res || !res.ok) {
            const data = res ? await res.json().catch(() => ({})) : {};
            showToast(errorText(data, "Could not restore the asset"), { error: true });
            return;
        }
        showToast(`${assetLabel(asset.name, asset.version)} is tracked again.`);
        loadAssets({ keep: true });
    }

    // --- Projects ----------------------------------------------------------
    // The project shown; null for the list.
    let projectId = null;
    let project = null;
    let projectRequest = 0;

    async function getJson(path) {
        const res = await apiFetch(path).catch(() => null);
        return { status: res ? res.status : 0, data: res && res.ok ? await res.json().catch(() => null) : null };
    }

    async function loadProjects({ keep = false } = {}) {
        const request = ++projectRequest;
        const id = projectId;
        const parts = ["projectsTableWrap", "projectsEmpty", "projectView", "projectsError"];
        if (!keep) {
            parts.forEach((part) => $(part).classList.add("hidden"));
            $("projectsLoading").classList.remove("hidden");
        }
        project = keep && project && project.id === id ? project : null;
        renderProjectHead();
        const answers = id
            ? await Promise.all([
                  getJson("/projects/" + id),
                  fetchAllAssets("&project_id=" + id).catch(() => []),
                  fetchExposure(),
              ])
            : [await getJson("/projects")];
        if (request !== projectRequest) return;
        parts.forEach((part) => $(part).classList.add("hidden"));
        $("projectsLoading").classList.add("hidden");
        const [{ status, data }, used, exposure] = answers;
        if (!data) {
            $("projectsErrorText").textContent =
                status === 404 ? "This project does not exist any more." : "Could not load the projects.";
            $("projectsRetry").classList.toggle("hidden", status === 404);
            $("projectsError").classList.remove("hidden");
            return;
        }
        if (id) {
            project = data;
            exposureById = exposure;
            watchScans(used.filter((a) => !a.last_scanned_at).length);
            renderProjectHead();
            renderProject(used);
        } else {
            renderProjects(data.projects);
        }
    }

    function renderProjectHead() {
        $("projectBack").classList.toggle("hidden", !projectId);
        $("projectRename").classList.toggle("hidden", !project || !can("assets:write"));
        $("projectDelete").classList.toggle("hidden", !project || !can("assets:write"));
        $("sectionTitle").textContent = project ? project.name : SECTION_TITLES.projects;
    }

    function severityCounts(bySev) {
        return SEV_ORDER.filter((k) => bySev[k])
            .map((k) => `<span class="sev-count"><span class="badge-sev ${SEV_CLASS[k]}">${k}</span> ${formatCount(bySev[k])}</span>`)
            .join("");
    }

    function renderProjects(list) {
        $("projectsEmpty").classList.toggle("hidden", list.length > 0);
        $("projectsTableWrap").classList.toggle("hidden", !list.length);
        $("projectsBody").innerHTML = list
            .map(
                (p) => `<tr>
                    <td><a href="#/projects?id=${esc(p.id)}"><strong>${esc(p.name)}</strong></a></td>
                    <td>${p.vulnerabilities ? `<span class="sev-counts">${severityCounts(p.by_severity)}</span>` : '<span class="exposure__none">None</span>'}</td>
                    <td>${p.kev ? `<span class="kev-badge">KEV ${formatCount(p.kev)}</span>` : '<span class="dash">\u2014</span>'}</td>
                    <td>${formatCount(p.assets)}</td>
                    <td>${formatDate(p.last_import_at)}</td>
                </tr>`
            )
            .join("");
    }

    function daysText(days) {
        if (days === null) return "\u2014";
        if (days < 1) return "under a day";
        const whole = Math.round(days);
        return plural(whole, "day", "days");
    }

    function renderProject(used) {
        const bySev = project.by_severity;
        $("projectImported").textContent = project.last_import_at
            ? "Last SBOM imported on " + new Date(project.last_import_at).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })
            : "No SBOM imported yet.";
        $("projectFindings").textContent = formatCount(project.vulnerabilities);
        $("projectKev").textContent = formatCount(project.kev);
        $("projectCritHigh").textContent = formatCount((bySev.CRITICAL || 0) + (bySev.HIGH || 0));
        $("projectAssets").textContent = formatCount(project.assets);
        $("projectBars").innerHTML = severityBars(bySev);

        const times = project.resolutions;
        const row = (label, t) => `<tr><td>${label}</td><td>${formatCount(t.count)}</td><td>${daysText(t.median_days)}</td></tr>`;
        $("projectTimes").innerHTML = times.total.count
            ? `<p class="triage__summary"><strong>${daysText(times.total.median_days)}</strong>median, over ${plural(times.total.count, "vulnerability", "vulnerabilities")} resolved</p>
               <table class="mini-table"><thead><tr><th></th><th>Resolved</th><th>Median</th></tr></thead><tbody>
               ${row("Package updated or dropped", times.package_dropped)}
               ${row("No longer found by a scan", times.not_found)}
               ${SEV_ORDER.filter((k) => times.by_severity[k]).map((k) => row(`<span class="badge-sev ${SEV_CLASS[k]}">${k}</span>`, times.by_severity[k])).join("")}
               </tbody></table>`
            : '<span class="muted">Nothing resolved yet. It is measured from when the project was first exposed.</span>';

        const rank = (a) => {
            const e = exposureById && exposureById.get(String(a.id));
            return e ? SEV_ORDER.indexOf((e.worst || "UNKNOWN").toUpperCase()) : SEV_ORDER.length;
        };
        used.sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
        $("projectAssetsBody").innerHTML =
            used
                .map(
                    (a) => `<tr>
                        <td class="mono">${esc(a.name)}</td>
                        <td>${a.version ? esc(a.version) : '<span class="dash">\u2014</span>'}</td>
                        <td>${exposureCell(a)}</td>
                        <td>${a.ecosystem ? `<span class="pill pill--eco">${esc(a.ecosystem)}</span>` : '<span class="dash">\u2014</span>'}</td>
                        <td>${projectPills(a.projects.filter((p) => p.id !== project.id))}</td>
                    </tr>`
                )
                .join("") || '<tr><td colspan="5" class="muted">It uses no assets. Import its SBOM.</td></tr>';
        $("projectAssetsBody").querySelectorAll("[data-findings]").forEach((b) => {
            const a = used.find((x) => String(x.id) === b.dataset.findings);
            b.onclick = () => showAssetFindings(a.id, assetLabel(a.name, a.version));
        });
        $("projectView").classList.remove("hidden");
    }

    // The vulnerability list narrowed to the project, other filters cleared.
    function showProjectFindings(sort) {
        clearAssetFilter();
        findState.project = project.id;
        $("findStatus").value = "";
        $("findSeverity").value = "";
        $("findSearch").value = "";
        syncSuppressedToggle();
        findState.sort = sort || null;
        findState.order = "desc";
        showSection("findings");
    }

    // The list's project filter; hidden until there is a project to choose.
    async function loadProjectOptions() {
        const mine = teamSwitches;
        const { data } = await getJson("/projects");
        if (mine !== teamSwitches || !data) return;
        const select = $("findProject");
        const options = data.projects.map((p) => new Option(p.name, p.id));
        if (findState.project && !data.projects.some((p) => p.id === findState.project)) {
            options.push(new Option("Unknown project", findState.project));
        }
        select.replaceChildren(new Option("All projects", ""), ...options);
        select.value = findState.project || "";
        select.classList.toggle("hidden", !options.length);
    }

    function openProjectModal() {
        $("projectName").value = project.name;
        $("projectFormError").classList.add("hidden");
        $("projectModal").classList.remove("hidden");
        $("projectName").select();
    }

    function closeProjectModal() {
        $("projectModal").classList.add("hidden");
    }

    async function renameProject(event) {
        event.preventDefault();
        $("projectSubmit").disabled = true;
        const res = await sendTeam("PATCH", "/projects/" + project.id, { name: $("projectName").value });
        $("projectSubmit").disabled = false;
        if (!res.ok) {
            $("projectFormError").textContent = res.error || "Could not rename the project.";
            $("projectFormError").classList.remove("hidden");
            return;
        }
        closeProjectModal();
        loadProjects({ keep: true });
    }

    async function deleteProject() {
        const question = `Delete the project ${project.name}? Assets that only it uses are archived: no longer scanned, their history kept. Its resolution times are lost.`;
        if (!confirm(question)) return;
        const { name, id } = project;
        const res = await sendTeam("DELETE", "/projects/" + id);
        if (!res.ok) {
            showToast(res.error || "Could not delete the project.", { error: true });
            return;
        }
        showToast(`Deleted ${name}${res.data.archived ? `: ${plural(res.data.archived, "asset", "assets")} archived` : ""}.`);
        if (projectId !== id) return;
        projectId = null;
        showSection("projects", { replace: true });
    }

    function renderAssets() {
        const body = $("assetsBody");
        document.querySelectorAll("#assetView [data-view]").forEach((b) => {
            b.setAttribute("aria-pressed", String((b.dataset.view === "archived") === assetsArchived));
        });
        $("assetStateHead").textContent = assetsArchived ? "Archived" : "Vulnerabilities";
        $("assetsEmpty").textContent = assetsArchived
            ? "No archived assets. An asset is archived when no project uses it any more."
            : "No assets yet. Add your first asset, or import an SBOM, to start monitoring.";
        if (!assets.length) {
            $("assetsEmpty").classList.remove("hidden");
            $("assetsTableWrap").classList.add("hidden");
            return;
        }
        const q = ($("assetFilter").value || "").toLowerCase();
        const list = assets.filter(
            (a) =>
                !q ||
                (a.name || "").toLowerCase().includes(q) ||
                (a.version || "").toLowerCase().includes(q) ||
                (a.projects || []).some((p) => p.name.toLowerCase().includes(q))
        );
        $("assetsEmpty").classList.add("hidden");
        $("assetsTableWrap").classList.remove("hidden");
        body.innerHTML = list
            .map((a) => {
                const eco = a.ecosystem
                    ? `<span class="pill pill--eco">${esc(a.ecosystem)}</span>`
                    : '<span class="dash">\u2014</span>';
                const match = a.cpe
                    ? `<span class="pill pill--cpe" title="${esc(a.cpe)}">CPE</span>`
                    : '<span class="pill pill--cpe">keyword</span>';
                const actions = can("assets:write")
                    ? (assetsArchived
                          ? `<button class="btn btn--sm" data-restore="${esc(a.id)}">Restore</button>`
                          : `<button class="icon-btn" data-edit="${esc(a.id)}" title="Edit">${EDIT_SVG}</button>`) +
                      `
                        <button class="icon-btn icon-btn--danger" data-del="${esc(a.id)}" title="Delete">${TRASH_SVG}</button>`
                    : "";
                return `<tr>
                    <td class="mono">${esc(a.name)}</td>
                    <td>${a.version ? esc(a.version) : '<span class="dash">\u2014</span>'}</td>
                    <td>${assetsArchived ? `<span class="exposure__none">${formatDate(a.archived_at)}</span>` : exposureCell(a)}</td>
                    <td>${eco}</td>
                    <td>${match}</td>
                    <td>${projectPills(a.projects)}</td>
                    <td class="cell-summary">${a.description ? esc(a.description) : '<span class="dash">\u2014</span>'}</td>
                    <td class="cell-actions"><div class="row-actions">${actions}</div></td>
                </tr>`;
            })
            .join("");
        body.querySelectorAll("[data-edit]").forEach((b) => {
            b.onclick = () => openAssetModal(b.dataset.edit);
        });
        body.querySelectorAll("[data-restore]").forEach((b) => {
            b.onclick = () => restoreAsset(b);
        });
        body.querySelectorAll("[data-del]").forEach((b) => {
            b.onclick = () => deleteAsset(b.dataset.del);
        });
        body.querySelectorAll("[data-findings]").forEach((b) => {
            const a = assets.find((x) => String(x.id) === b.dataset.findings);
            b.onclick = () => showAssetFindings(b.dataset.findings, assetLabel(a && a.name, a && a.version));
        });
    }

    let ecosystemsLoaded = false;

    async function loadEcosystems() {
        if (ecosystemsLoaded) return;
        const res = await apiFetch("/assets/ecosystems");
        if (!res.ok) return;
        ecosystemsLoaded = true;
        $("assetEcosystems").replaceChildren(
            ...(await res.json()).map((name) => {
                const option = document.createElement("option");
                option.value = name;
                return option;
            })
        );
    }

    function openAssetModal(id) {
        loadEcosystems();
        $("assetModalError").classList.add("hidden");
        const editing = assets.find((a) => a.id === id);
        $("assetModalTitle").textContent = editing ? "Edit asset" : "Add asset";
        $("assetId").value = editing ? editing.id : "";
        $("assetName").value = editing ? editing.name || "" : "";
        $("assetVersion").value = editing ? editing.version || "" : "";
        $("assetEcosystem").value = editing ? editing.ecosystem || "" : "";
        $("assetCpe").value = editing ? editing.cpe || "" : "";
        $("assetDescription").value = editing ? editing.description || "" : "";
        $("assetModal").classList.remove("hidden");
        $("assetName").focus();
    }

    function closeAssetModal() {
        $("assetModal").classList.add("hidden");
    }

    async function submitAsset(event) {
        event.preventDefault();
        $("assetModalError").classList.add("hidden");
        const id = $("assetId").value;
        const payload = {
            name: $("assetName").value,
            version: $("assetVersion").value || null,
            cpe: $("assetCpe").value || null,
            ecosystem: $("assetEcosystem").value.trim() || null,
            description: $("assetDescription").value || null,
        };
        const res = await apiFetch(id ? "/assets/" + id : "/assets/", {
            method: id ? "PATCH" : "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
        });
        if (!res.ok) {
            const d = await res.json().catch(() => ({}));
            $("assetModalError").textContent = errorText(d, "Could not save asset");
            $("assetModalError").classList.remove("hidden");
            return false;
        }
        closeAssetModal();
        loadAssets();
        return false;
    }

    async function deleteAsset(id) {
        const asset = assets.find((a) => a.id === id);
        const name = asset
            ? asset.name + (asset.version ? " " + asset.version : "")
            : "this asset";
        if (!confirm(`Delete ${name}? Its vulnerabilities and their triage status go with it.`)) {
            return;
        }
        const res = await apiFetch("/assets/" + id, { method: "DELETE" }).catch(() => null);
        if (!res || !res.ok) {
            showToast(`Could not delete ${name}.`, { error: true });
            return;
        }
        showToast(`Deleted ${name}.`);
        loadAssets();
    }

    // --- Findings ----------------------------------------------------------
    // The server filters, sorts and pages: the browser holds one page only.
    const FIND_PAGE = 50;
    // asset: { id, label } when the list shows one asset's findings.
    const findState = { offset: 0, matched: 0, sort: null, order: "desc", asset: null, project: null };
    let findSearchTimer = null;

    // Asking for a suppressed status (fixed, false positive, accepted risk)
    // implies showing suppressed findings, or the list is always empty.
    function suppressedStatusChosen() {
        return SUPPRESSED.has($("findStatus").value);
    }

    // What the user chose, restored once the status filter no longer forces it.
    let suppressedChoice = false;

    function syncSuppressedToggle() {
        const forced = suppressedStatusChosen();
        $("findSuppressed").disabled = forced;
        $("findSuppressed").checked = forced || suppressedChoice;
    }

    // The list's filters and order: the page asks for them, and so does the export.
    function findingsFilterParams() {
        const params = new URLSearchParams({
            include_suppressed: $("findSuppressed").checked || suppressedStatusChosen(),
        });
        const q = ($("findSearch").value || "").trim();
        if (q) params.set("q", q);
        if ($("findSeverity").value) params.set("severity", $("findSeverity").value);
        if ($("findStatus").value) params.set("status", $("findStatus").value);
        if (findState.asset) params.set("asset_id", findState.asset.id);
        if (findState.project) params.set("project_id", findState.project);
        if (findState.sort) {
            params.set("sort", findState.sort);
            params.set("order", findState.order);
        }
        return params;
    }

    function findingsQuery(refresh) {
        const params = findingsFilterParams();
        params.set("limit", FIND_PAGE);
        params.set("offset", findState.offset);
        if (refresh) params.set("refresh", "true");
        return "/findings?" + params;
    }

    // Only the latest request may render: a rescan answers long after the
    // user may have moved to another page or filter.
    let findRequest = 0;
    let scansRunning = 0;

    function showFindingsLoading() {
        $("findingsLoading").textContent = scansRunning
            ? "Scanning your assets\u2026 this can take a while."
            : "Loading vulnerabilities\u2026";
        $("findingsLoading").classList.remove("hidden");
        $("findRefresh")?.classList.toggle("is-busy", scansRunning > 0);
    }

    async function loadFindings(refresh = false, carriedNotice = "") {
        const request = ++findRequest;
        renderAssetChip();
        $("findProject").value = findState.project || "";
        if (currentSection === "findings") writeRoute();
        if (refresh) scansRunning++;
        showFindingsLoading();
        $("findingsError").classList.add("hidden");
        // A failed request must not read as "no vulnerabilities match".
        let data = null;
        let notice = carriedNotice;
        try {
            let res = await apiFetch(findingsQuery(refresh));
            if (res.status === 429) {
                notice = "Scan limit reached, showing the last results. Try again later.";
                res = await apiFetch(findingsQuery(false));
            }
            if (res.ok) data = await res.json();
        } catch (_) {
            /* shown as an error below */
        } finally {
            if (refresh && scansRunning) scansRunning--;
        }
        if (request !== findRequest) {
            // A newer request owns the table; re-read it once the scan is done.
            if (refresh) loadFindings(false, notice);
            return;
        }
        if (!data) {
            if (scansRunning === 0) {
                $("findingsLoading").classList.add("hidden");
                $("findRefresh")?.classList.remove("is-busy");
            }
            $("findingsEmpty").classList.add("hidden");
            $("findingsTableWrap").classList.add("hidden");
            $("findPager").classList.add("hidden");
            $("findingsError").classList.remove("hidden");
            return;
        }
        const matched = data.matched || 0;
        if (findState.offset > 0 && findState.offset >= matched) {
            // The results shrank below this page: go to the last page that exists.
            findState.offset = matched ? Math.floor((matched - 1) / FIND_PAGE) * FIND_PAGE : 0;
            if (matched) {
                replaceRoute = true;
                loadFindings(false, notice);
                return;
            }
        }
        if (scansRunning === 0) {
            $("findingsLoading").classList.add("hidden");
            $("findRefresh")?.classList.remove("is-busy");
        }
        findState.matched = matched;
        watchScans(data.unscanned_assets);
        renderScanInfo(data, notice);
        renderFindings(data.findings || []);
    }

    function refreshFindings() {
        loadFindings(true);
    }

    // Filters change what matches: start again from the first page.
    function reloadFindings() {
        findState.offset = 0;
        loadFindings();
    }

    // Typing replaces the URL entry instead of adding one per pause.
    function searchFindings() {
        clearTimeout(findSearchTimer);
        findSearchTimer = setTimeout(() => {
            replaceRoute = true;
            reloadFindings();
        }, 300);
    }

    function pageFindings(step) {
        goToFindingsPage(findState.offset / FIND_PAGE + step);
    }

    function goToFindingsPage(index) {
        const next = index * FIND_PAGE;
        if (next < 0 || next >= findState.matched || next === findState.offset) return;
        findState.offset = next;
        loadFindings();
    }

    // First, last and two pages around the current one; gaps become "null".
    function pageWindow(current, total) {
        const pages = [];
        for (let i = 0; i < total; i++) {
            if (i === 0 || i === total - 1 || Math.abs(i - current) <= 2) {
                if (pages.length && i - pages[pages.length - 1] > 1) pages.push(null);
                pages.push(i);
            }
        }
        return pages;
    }

    function sortFindingsBy(key) {
        if (findState.sort === key) {
            findState.order = findState.order === "asc" ? "desc" : "asc";
        } else {
            findState.sort = key;
            findState.order = ["cve_id", "asset_name", "status"].includes(key)
                ? "asc"
                : "desc";
        }
        reloadFindings();
    }

    function updateSortIndicators() {
        document.querySelectorAll("#section-findings th[data-sort]").forEach((th) => {
            const arrow = th.querySelector(".th-arrow");
            if (!arrow) return;
            arrow.textContent =
                th.dataset.sort === findState.sort
                    ? findState.order === "asc"
                        ? " \u2191"
                        : " \u2193"
                    : "";
        });
    }

    let lastScanInfo = null;
    function renderScanInfo(data, notice) {
        lastScanInfo = [data, notice];
        const parts = notice ? [notice] : [];
        if (data.last_scan) {
            parts.push("Last scan: " + new Date(data.last_scan).toLocaleString());
        }
        if (data.unscanned_assets) {
            parts.push(scanText());
        }
        $("findScanInfo").textContent = parts.join(" \u00b7 ");
        $("findScanInfo").classList.toggle("hidden", !parts.length);
    }

    function renderPager(shown) {
        const pager = $("findPager");
        pager.classList.toggle("hidden", findState.matched <= FIND_PAGE);
        const from = shown ? findState.offset + 1 : 0;
        $("findRange").textContent = `${from}\u2013${findState.offset + shown} of ${findState.matched}`;
        $("findPrev").disabled = findState.offset === 0;
        $("findNext").disabled = findState.offset + FIND_PAGE >= findState.matched;

        const current = Math.floor(findState.offset / FIND_PAGE);
        const total = Math.ceil(findState.matched / FIND_PAGE);
        renderPageButtons($("findPages"), current, total);
    }

    function renderPageButtons(pages, current, total) {
        pages.replaceChildren(
            ...pageWindow(current, total).map((i) => {
                if (i === null) {
                    const gap = document.createElement("span");
                    gap.className = "pager__gap";
                    gap.textContent = "\u2026";
                    return gap;
                }
                const btn = document.createElement("button");
                btn.className = "btn btn--sm" + (i === current ? " is-active" : "");
                btn.dataset.page = i;
                btn.textContent = i + 1;
                if (i === current) btn.setAttribute("aria-current", "page");
                return btn;
            })
        );
    }

    // The page on screen, for the detail panel and its previous/next.
    let shownFindings = [];
    // Rows ticked for a status change, by panelKey; only rows on this page.
    const selectedKeys = new Set();
    let lastChecked = null;

    function renderFindings(list) {
        shownFindings = list;
        updateSortIndicators();
        renderPager(list.length);
        const body = $("findingsBody");
        // Another page, filter or reload: keep only the rows still shown.
        const onPage = new Set(list.map(panelKey));
        for (const key of [...selectedKeys]) if (!onPage.has(key)) selectedKeys.delete(key);
        lastChecked = null;
        if (!list.length) {
            $("findingsEmpty").classList.remove("hidden");
            $("findingsTableWrap").classList.add("hidden");
            updateBulk();
            return;
        }
        $("findingsEmpty").classList.add("hidden");
        $("findingsTableWrap").classList.remove("hidden");
        body.innerHTML = list
            .map((f, i) => {
                const sevU = (f.severity || "UNKNOWN").toUpperCase();
                const cve = f.cve_url
                    ? `<a href="${esc(f.cve_url)}" target="_blank" rel="noopener">${esc(f.cve_id)}</a>`
                    : esc(f.cve_id);
                const asset =
                    `<span class="asset-id">${esc(f.asset_name || "\u2014")}` +
                    (f.asset_version ? ` <span class="muted">v${esc(f.asset_version)}</span>` : "") +
                    "</span>" +
                    (f.asset_ecosystem
                        ? ` <span class="pill pill--eco">${esc(f.asset_ecosystem)}</span>`
                        : "");
                const flag = f.notes
                    ? `<span class="note-flag" title="${esc(f.notes)}">${NOTE_SVG}<span class="visually-hidden">Has notes</span></span>`
                    : "";
                const classes = [];
                if (panelState && panelState.source === "findings" && panelKey(f) === panelState.key) {
                    classes.push("is-selected");
                }
                const checked = selectedKeys.has(panelKey(f));
                if (checked) classes.push("is-checked");
                return `<tr data-index="${i}" class="${classes.join(" ")}">
                    <td class="cell-select"><input type="checkbox" data-check="${i}" aria-label="Select ${esc(f.cve_id)} on ${esc(f.asset_name || "")}"${checked ? " checked" : ""}></td>
                    <td class="mono">${cve}</td>
                    <td>${asset}</td>
                    <td><span class="badge-sev ${SEV_CLASS[sevU] || "sev-unknown"}">${esc(sevU)}</span></td>
                    <td>${f.score != null ? esc(f.score) : '<span class="dash">\u2014</span>'}</td>
                    <td>${f.kev ? '<span class="kev-badge">KEV</span>' : '<span class="dash">\u2014</span>'}</td>
                    <td>${f.epss != null ? epssText(f.epss) : '<span class="dash">\u2014</span>'}</td>
                    <td><span class="status-cell">${statusSelect(f)}${flag}</span></td>
                    <td class="cell-summary">${esc(f.summary || "")}</td>
                    <td class="cell-actions"><button type="button" class="icon-btn" data-detail="${i}" aria-label="Details of ${esc(f.cve_id)}">${CHEVRON_SVG}</button></td>
                </tr>`;
            })
            .join("");
        body.querySelectorAll("select.status-select").forEach((sel) => {
            sel.onchange = () =>
                changeFindingStatus(sel.dataset.asset, sel.dataset.cve, sel);
        });
        updateBulk();
        syncPanel("findings");
    }

    // --- Several rows at once ----------------------------------------------
    function updateBulk() {
        const n = selectedKeys.size;
        $("bulkBar").classList.toggle("hidden", n === 0);
        $("bulkCount").textContent = n === 1 ? "1 selected" : `${formatCount(n)} selected`;
        const all = $("selectPage");
        all.checked = n > 0 && n === shownFindings.length;
        all.indeterminate = n > 0 && n < shownFindings.length;
        document.querySelectorAll("#findingsBody tr[data-index]").forEach((tr) => {
            const f = shownFindings[Number(tr.dataset.index)];
            const on = Boolean(f && selectedKeys.has(panelKey(f)));
            tr.classList.toggle("is-checked", on);
            const box = tr.querySelector("[data-check]");
            if (box) box.checked = on;
        });
    }

    // Shift+click ticks or unticks every row since the last one clicked.
    function checkRow(index, on, range) {
        const from = range && lastChecked !== null ? Math.min(lastChecked, index) : index;
        const to = range && lastChecked !== null ? Math.max(lastChecked, index) : index;
        for (let i = from; i <= to; i++) {
            const key = panelKey(shownFindings[i]);
            if (on) selectedKeys.add(key);
            else selectedKeys.delete(key);
        }
        lastChecked = index;
        updateBulk();
    }

    function selectPage(on) {
        selectedKeys.clear();
        if (on) shownFindings.forEach((f) => selectedKeys.add(panelKey(f)));
        lastChecked = null;
        updateBulk();
    }

    async function postStatus(status, list) {
        const res = await apiFetch("/findings/status", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                status,
                findings: list.map((f) => ({ asset_id: f.asset_id, cve_id: f.cve_id })),
            }),
        }).catch(() => null);
        return Boolean(res && res.ok);
    }

    async function applyBulk() {
        const chosen = shownFindings.filter((f) => selectedKeys.has(panelKey(f)));
        if (!chosen.length) return;
        const status = $("bulkStatus").value;
        const label = STATUS_LABELS[status] || status;
        const what = chosen.length === 1 ? "1 vulnerability" : `${formatCount(chosen.length)} vulnerabilities`;
        $("bulkApply").classList.add("is-busy");
        const ok = await postStatus(status, chosen);
        $("bulkApply").classList.remove("is-busy");
        if (!ok) {
            showToast(`Could not change ${what}. Nothing was changed.`, { error: true });
            return;
        }
        // Undo puts each one back to its own previous status.
        const before = new Map();
        for (const f of chosen) {
            const prev = f.status || "open";
            if (prev === status) continue;
            if (!before.has(prev)) before.set(prev, []);
            before.get(prev).push(f);
        }
        showToast(`${what} marked as ${label}.`, {
            action: "Undo",
            onAction: async () => {
                const results = await Promise.all([...before].map(([prev, group]) => postStatus(prev, group)));
                showToast(
                    results.every(Boolean) ? `${what} restored.` : "Could not restore every status.",
                    { error: !results.every(Boolean) }
                );
                loadFindings();
            },
        });
        selectedKeys.clear();
        loadFindings();
    }

    function statusSelect(f) {
        const cur = f.status || "open";
        if (!can("findings:triage")) return esc(STATUS_LABELS[cur] || cur);
        const opts = Object.entries(STATUS_LABELS)
            .map(([v, l]) => `<option value="${v}" ${v === cur ? "selected" : ""}>${l}</option>`)
            .join("");
        const cls = SUPPRESSED.has(cur) ? " is-suppressed" : "";
        return `<select class="status-select${cls}" data-asset="${esc(f.asset_id)}" data-cve="${esc(f.cve_id)}" data-current="${esc(cur)}" aria-label="Triage status of ${esc(f.cve_id)}">${opts}</select>`;
    }

    // Notes left undefined are not sent: the server keeps the stored ones.
    async function patchFindingStatus(assetId, cveId, status, notes) {
        const body = notes === undefined ? { status } : { status, notes };
        const res = await apiFetch(
            "/assets/" + assetId + "/vulnerabilities/" + encodeURIComponent(cveId),
            {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(body),
            }
        ).catch(() => null);
        return Boolean(res && res.ok);
    }

    async function changeFindingStatus(assetId, cveId, sel) {
        if (!assetId) return;
        const previous = sel.dataset.current || "open";
        const status = sel.value;
        sel.disabled = true;
        const ok = await patchFindingStatus(assetId, cveId, status);
        sel.disabled = false;
        if (!ok) {
            sel.value = previous;
            showToast(`Could not change the status of ${cveId}.`, { error: true });
            return;
        }
        // The new status may move the row out of the current filters: say what
        // happened, and let the user take it back.
        showToast(`${cveId} marked as ${STATUS_LABELS[status] || status}.`, {
            action: "Undo",
            onAction: async () => {
                if (await patchFindingStatus(assetId, cveId, previous)) {
                    showToast(`${cveId} is ${STATUS_LABELS[previous] || previous} again.`);
                } else {
                    showToast(`Could not restore the status of ${cveId}.`, { error: true });
                }
                loadFindings();
            },
        });
        loadFindings();
    }

    // --- Finding detail panel ---------------------------------------------
    // panelState: the finding shown, its row position when opened and the
    // element to return focus to. The list may reload underneath (a rescan,
    // a status that filters the row out): the panel follows the finding by key.
    let panelState = null;
    // Where the panel opens from: the rows, the findings shown in them, their
    // position in the whole list and how to reload them after a save.
    const PANEL_SOURCES = {
        findings: {
            body: "findingsBody",
            list: () => shownFindings,
            first: () => findState.offset,
            total: () => findState.matched,
            reload: () => loadFindings(),
        },
        urgent: {
            body: "urgentList",
            list: () => urgentFindings,
            first: () => 0,
            total: () => urgentFindings.length,
            reload: () => loadOverview(false, { quiet: true }),
        },
    };
    const panelSource = () => PANEL_SOURCES[panelState.source];
    const panelKey = (f) => f.asset_id + "|" + f.cve_id;
    const panelIsOpen = () => !$("findingPanel").classList.contains("hidden");

    function formatDate(value) {
        if (!value) return "\u2014";
        const date = new Date(value);
        return isNaN(date) ? esc(value) : date.toLocaleDateString(undefined, { dateStyle: "medium" });
    }

    function panelLinks(f) {
        const links = [];
        if (f.cve_url) {
            links.push([f.cve_url, f.cve_id.startsWith("CVE-") ? "CVE record (cve.org)" : "OSV advisory"]);
        }
        if (f.cve_id.startsWith("CVE-")) {
            links.push([`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(f.cve_id)}`, "NVD"]);
            links.push([`https://osv.dev/vulnerability/${encodeURIComponent(f.cve_id)}`, "OSV"]);
        }
        if (f.kev) {
            links.push([
                `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${encodeURIComponent(f.cve_id)}`,
                "CISA Known Exploited Vulnerabilities",
            ]);
        }
        return links
            .map(([href, label]) => `<li><a href="${esc(href)}" target="_blank" rel="noopener">${esc(label)} \u2197</a></li>`)
            .join("");
    }

    function fillPanel(f, { keepForm = false } = {}) {
        const sevU = (f.severity || "UNKNOWN").toUpperCase();
        $("panelTitle").textContent = f.cve_id;
        $("panelBadges").innerHTML =
            `<span class="badge-sev ${SEV_CLASS[sevU] || "sev-unknown"}">${esc(sevU)}</span>` +
            (f.kev ? '<span class="kev-badge">KEV</span>' : "") +
            `<span class="panel__metric">CVSS <strong>${f.score != null ? esc(f.score) : "\u2014"}</strong></span>` +
            `<span class="panel__metric">EPSS <strong>${f.epss != null ? epssText(f.epss) : "\u2014"}</strong></span>`;
        $("panelAsset").innerHTML =
            esc(f.asset_name || "\u2014") +
            (f.asset_version ? ` <span class="muted">v${esc(f.asset_version)}</span>` : "") +
            (f.asset_ecosystem ? ` <span class="pill pill--eco">${esc(f.asset_ecosystem)}</span>` : "");
        const filtered = findState.asset && findState.asset.id === String(f.asset_id);
        if (f.asset_id && !(filtered && panelState && panelState.source === "findings")) {
            $("panelAsset").insertAdjacentHTML(
                "beforeend",
                '<button type="button" id="panelAssetFindings" class="link-btn link-btn--inline">All its vulnerabilities &rsaquo;</button>'
            );
            $("panelAssetFindings").onclick = () =>
                showAssetFindings(f.asset_id, assetLabel(f.asset_name, f.asset_version));
        }
        $("panelProjects").innerHTML = projectPills(f.projects);
        // Nearest upgrade first; the others are later releases or branches.
        const [nearest, ...later] = f.fixed_versions || [];
        $("panelFixed").innerHTML = nearest
            ? `<strong>${esc(nearest)}</strong>` +
              (later.length ? ` <span class="muted">or ${later.map(esc).join(", ")}</span>` : "")
            : '<span class="muted">No fixed version known</span>';
        $("panelPublished").innerHTML = formatDate(f.publish_date);
        $("panelModified").innerHTML = formatDate(f.modified_date);
        $("panelReason").textContent = f.relevance_reason || "\u2014";
        $("panelSummary").textContent = f.summary || "No summary published yet.";
        $("panelLinks").innerHTML = panelLinks(f);
        if (!keepForm) {
            $("panelStatus").value = f.status || "open";
            $("panelNotes").value = f.notes || "";
        }
        updatePanelDirty();
    }

    // --- The finding's history (its audit events) ---
    const RESOLVED_WHY = {
        not_found_by_scan: "the scan no longer finds it",
        asset_changed: "the asset was changed",
        asset_archived: "the asset was archived",
    };

    function historyText(event) {
        const d = event.details || {};
        const status = (value) => `<strong>${esc(STATUS_LABELS[value] || value)}</strong>`;
        switch (event.action) {
            case "finding.detected":
                return "Detected" + (d.severity ? ` with severity <strong>${esc(d.severity)}</strong>` : "");
            case "finding.resolved":
                return "Resolved" + (RESOLVED_WHY[d.reason] ? `: ${RESOLVED_WHY[d.reason]}` : "");
            case "finding.reopened":
                return "Found again by a scan";
            case "finding.escalated":
                return d.alert === "kev_added"
                    ? "Added to the CISA KEV catalog"
                    : `Severity raised from <strong>${esc(d.previous_severity)}</strong> to <strong>${esc(d.severity)}</strong>`;
            case "finding.status_changed":
                return `Status changed from ${status(d.from)} to ${status(d.to)}`;
            case "finding.notes_changed":
                return d.notes ? "Notes changed" : "Notes cleared";
            default:
                return esc(event.action);
        }
    }

    function historyItem(text, when, { actor, by, note } = {}) {
        const date = new Date(when);
        const time = date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
        const who = actor === "user" ? `${isMe(by) ? "You" : esc(by)} \u00b7 ` : actor === "system" ? "Scan \u00b7 " : "";
        return (
            `<li class="history__item${actor === "user" ? " history__item--user" : ""}">` +
            `<div>${text}</div>` +
            (note ? `<div class="history__note">${esc(note)}</div>` : "") +
            `<div class="history__meta">${who}<time datetime="${esc(when)}">${esc(time)}</time></div></li>`
        );
    }

    async function loadHistory() {
        if (!panelState) return;
        const { key, finding } = panelState;
        const url = `/findings/${finding.asset_id}/${encodeURIComponent(finding.cve_id)}/history`;
        const res = await apiFetch(url).catch(() => null);
        const history = res && res.ok ? await res.json().catch(() => null) : null;
        // The panel moved to another finding, or closed, meanwhile.
        if (!panelState || panelState.key !== key) return;
        if (!history) {
            $("panelHistory").innerHTML = '<li class="muted">Could not load the history.</li>';
            return;
        }
        const items = history.events.map((e) =>
            historyItem(historyText(e), e.occurred_at, { actor: e.actor, by: e.user_email, note: (e.details || {}).notes })
        );
        // Findings older than the audit log have no event for their detection.
        const detected = history.events.some((e) => e.action === "finding.detected");
        if (!detected && history.first_seen) items.push(historyItem("First seen", history.first_seen));
        $("panelHistory").innerHTML = items.join("") || '<li class="muted">Nothing recorded yet.</li>';
    }

    // --- History: every change, a few lines per day ---------------------------
    const HISTORY_DAYS = 14;
    const EVENTS_PAGE = 100;
    const HISTORY_KINDS = ["", "vulnerabilities", "triage", "assets", "team"];
    let historyKind = "";
    // The "before" of the next page; only the latest request may render.
    let historyOlder = null;
    let historyRequest = 0;
    // What each line that opens is about, by its data-change.
    let historyLines = [];

    const words = (name) => esc(String(name).replaceAll("_", " "));

    function assetChangeText(event) {
        const value = (v) => (v ? `<strong>${esc(v)}</strong>` : "none");
        const changes = Object.entries((event.details || {}).changes || {}).map(
            ([key, c]) => `${words(key)} from ${value(c.from)} to ${value(c.to)}`
        );
        return changes.length ? changes.join(", ") : "Asset changed";
    }

    async function loadChanges(earlier = false) {
        const request = ++historyRequest;
        $("historyError").classList.add("hidden");
        $("historyLoading").classList.remove("hidden");
        $("historyMore").disabled = true;
        if (!earlier) {
            document.querySelectorAll("#historyKind [data-kind]").forEach((b) => {
                b.setAttribute("aria-pressed", String(b.dataset.kind === historyKind));
            });
        }
        const params = { days: HISTORY_DAYS };
        if (historyKind) params.kind = historyKind;
        if (earlier && historyOlder) params.before = historyOlder;
        const data = await fetchChanges(params);
        if (request !== historyRequest) return;
        $("historyLoading").classList.add("hidden");
        $("historyMore").disabled = false;
        $("historyError").classList.toggle("hidden", !!data);
        if (!earlier) {
            historyLines = [];
            $("historyList").innerHTML = "";
        }
        if (!data) {
            if (!earlier) $("historyEmpty").classList.add("hidden");
            return;
        }
        historyOlder = data.older;
        // The last days were empty, but there are older ones: go on to them.
        if (!earlier && !data.days.length && historyOlder) {
            loadChanges(true);
            return;
        }
        $("historyList").insertAdjacentHTML(
            "beforeend",
            data.days
                .map((day) => {
                    const rows = day.changes.map((c) => {
                        if (!changeOpens(c)) return changeRow(c);
                        historyLines.push({ change: c, date: day.date });
                        return changeRow(c, historyLines.length - 1);
                    });
                    return `<section class="card history-day"><h2 class="changes__day">${esc(dayLabel(day.date))}</h2><ul class="changes">${rows.join("")}</ul></section>`;
                })
                .join("")
        );
        $("historyMore").classList.toggle("hidden", !historyOlder);
        $("historyEmpty").classList.toggle("hidden", $("historyList").childElementCount > 0);
    }

    // Lines that count several events, or an asset's changes, open to list them.
    function changeOpens(c) {
        return !c.cve_id && (c.action.startsWith("finding.") || c.count > 1 || c.action === "asset.updated");
    }

    function toggleChange(button) {
        const box = $(button.getAttribute("aria-controls"));
        const open = button.getAttribute("aria-expanded") !== "true";
        button.setAttribute("aria-expanded", String(open));
        box.classList.toggle("hidden", !open);
        if (open && !box.childElementCount) loadChangeEvents(box, Number(button.dataset.change));
    }

    async function loadChangeEvents(box, index) {
        const { change, date } = historyLines[index];
        const offset = box.querySelectorAll(".change-event").length;
        box.querySelector(".change-events__more")?.remove();
        box.insertAdjacentHTML("beforeend", '<li class="muted">Loading&hellip;</li>');
        const params = new URLSearchParams({
            // An admin would otherwise read every team's events.
            team_only: "true",
            action: change.action,
            since: dayStart(date),
            until: dayStart(date, 1),
            limit: EVENTS_PAGE,
            offset,
        });
        if (change.asset_id) params.set("asset_id", change.asset_id);
        const res = await apiFetch("/audit?" + params).catch(() => null);
        const data = res && res.ok ? await res.json().catch(() => null) : null;
        box.lastElementChild?.remove();
        if (!data) {
            box.insertAdjacentHTML(
                "beforeend",
                `<li class="change-events__more">Could not load the list. <button type="button" class="link-btn" data-more="${index}">Try again</button></li>`
            );
            return;
        }
        const rank = (e) => {
            const at = SEV_ORDER.indexOf((e.details || {}).severity);
            return at < 0 ? SEV_ORDER.length : at;
        };
        const events = change.action === "finding.detected" ? data.events.sort((a, b) => rank(a) - rank(b)) : data.events;
        box.insertAdjacentHTML("beforeend", events.map((e) => changeEvent(e, change)).join(""));
        const left = data.total - offset - data.events.length;
        if (left > 0 && data.events.length) {
            box.insertAdjacentHTML(
                "beforeend",
                `<li class="change-events__more"><button type="button" class="link-btn" data-more="${index}">Show more (${formatCount(left)} left)</button></li>`
            );
        }
    }

    function changeEvent(e, change) {
        const d = e.details || {};
        const parts = [];
        if (e.cve_id) {
            // Resolved findings and those of a deleted asset are not in the list.
            const listed = e.asset_id && !change.asset_deleted && e.action !== "finding.resolved";
            const query = new URLSearchParams({ q: e.cve_id, suppressed: "1", asset: e.asset_id || "" });
            parts.push(
                listed
                    ? `<a class="mono" href="#/findings?${esc(query)}">${esc(e.cve_id)}</a>`
                    : `<span class="mono">${esc(e.cve_id)}</span>`
            );
        }
        if (e.action === "finding.detected") {
            const sev = d.severity || "UNKNOWN";
            parts.push(`<span class="badge-sev ${SEV_CLASS[sev] || "sev-unknown"}">${esc(sev)}</span>`);
        } else if (e.action === "asset.updated") {
            parts.push(`<span>${assetChangeText(e)}</span>`);
        } else if (e.action.startsWith("finding.")) {
            parts.push(`<span>${historyText(e)}</span>`);
        } else if (e.action.startsWith("team.")) {
            parts.push(`<span>${teamText(e)}</span>`);
        } else if (e.action.startsWith("project.")) {
            parts.push(`<span>${projectText(e)}</span>`);
        }
        if (inSharedTeam() && e.actor === "user" && !change.by && !namesActor(e.action)) {
            parts.push(`<span class="muted">by ${personName(e.user_email)}</span>`);
        }
        if (!change.asset_id && e.asset_name) parts.push(`<span class="muted">${esc(e.asset_name)}</span>`);
        if (d.notes) parts.push(`<span class="change__note">${esc(d.notes)}</span>`);
        return `<li class="change-event">${parts.join(" ")}</li>`;
    }

    // A day in the user's time zone, as the instant it starts.
    function dayStart(value, days = 0) {
        const date = new Date(value + "T00:00");
        date.setDate(date.getDate() + days);
        return date.toISOString();
    }

    // --- API tokens (user menu) -----------------------------------------------
    const TOKEN_PERMISSIONS = {
        "sbom:check": "Check an SBOM (CI)",
        "findings:read": "Read assets and vulnerabilities",
        "findings:triage": "Triage vulnerabilities",
        "assets:write": "Add, change and delete assets",
        "scan:run": "Start scans",
    };
    const tokenCan = (t) => t.permissions.map((p) => esc(TOKEN_PERMISSIONS[p] || p)).join(" \u00b7 ");

    // Those the role in the chosen team has; a new token starts with the CI one.
    function showTokenPermissions() {
        const ticked = tickedPermissions();
        const team = teams.find((t) => t.id === $("tokenTeam").value);
        const inputs = Object.entries(TOKEN_PERMISSIONS)
            .filter(([value]) => !team || team.permissions.includes(value))
            .map(
                ([value, text]) =>
                    `<label class="check"><input type="checkbox" value="${value}"${ticked.includes(value) ? " checked" : ""}> ${text}</label>`,
            );
        $("tokenPermissions").innerHTML = "<legend>It can</legend>" + inputs.join("");
    }

    function tickedPermissions() {
        return [...$("tokenPermissions").querySelectorAll("input:checked")].map((box) => box.value);
    }

    function resetTokenForm() {
        $("tokenForm").reset();
        $("tokenTeam").innerHTML = teams.map((t) => `<option value="${esc(t.id)}">${esc(t.name)}</option>`).join("");
        $("tokenTeam").value = team ? team.id : "";
        // Who only has the personal team has nothing to choose.
        $("tokenTeamField").classList.toggle("hidden", teams.length < 2);
        $("tokenPermissions").innerHTML = '<input type="checkbox" value="sbom:check" checked>';
        showTokenPermissions();
    }

    function openTokens() {
        $("userMenu").classList.add("hidden");
        resetTokenForm();
        $("tokenSubmit").disabled = false;
        hideNewToken();
        $("tokensMsg").className = "hidden";
        $("tokensList").innerHTML = '<li class="muted">Loading&hellip;</li>';
        $("tokensModal").classList.remove("hidden");
        $("tokensClose").focus();
        loadTokens();
    }

    function closeTokens() {
        hideNewToken();
        $("tokensModal").classList.add("hidden");
    }

    // The text leaves the page with the box that shows it.
    function hideNewToken() {
        $("tokenText").value = "";
        $("tokenNew").classList.add("hidden");
    }

    async function loadTokens() {
        const res = await apiFetch("/user/tokens").catch(() => null);
        const data = res && res.ok ? await res.json().catch(() => null) : null;
        if (!data) {
            $("tokensList").innerHTML = "";
            showCardMessage("tokensMsg", "Could not load your API tokens.", false);
            return;
        }
        $("tokensList").innerHTML =
            data.tokens
                .map((t) => {
                    const expired = new Date(t.expires_at) <= new Date();
                    const used = t.last_used_at ? `last used ${formatDate(t.last_used_at)}` : "never used";
                    return `<li class="token">
                        <div class="token__what">
                            <strong>${esc(t.name)}</strong> <span class="pill pill--cpe">${esc(t.team_name)}</span>
                            <div class="token__meta">${tokenCan(t)}</div>
                            <div class="token__meta"><span class="token__hint">cvw_\u2026${esc(t.hint)}</span> \u00b7 <span${expired ? ' class="token__expired"' : ""}>${expired ? "expired" : "expires"} ${formatDate(t.expires_at)}</span> \u00b7 ${used}</div>
                        </div>
                        <button type="button" class="btn btn--sm" data-revoke="${esc(t.id)}" data-name="${esc(t.name)}">${expired ? "Remove" : "Revoke"}</button>
                    </li>`;
                })
                .join("") || '<li class="muted">No API tokens yet.</li>';
    }

    async function createToken(event) {
        event.preventDefault();
        hideNewToken();
        $("tokensMsg").className = "hidden";
        const permissions = tickedPermissions();
        if (!permissions.length) {
            showCardMessage("tokensMsg", "Tick at least one thing the token can do.", false);
            return;
        }
        $("tokenSubmit").disabled = true;
        const res = await apiFetch("/user/tokens", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                name: $("tokenName").value.trim(),
                permissions,
                team_id: $("tokenTeam").value || null,
                expires_in_days: Number($("tokenDays").value),
            }),
        }).catch(() => null);
        const data = res ? await res.json().catch(() => ({})) : {};
        $("tokenSubmit").disabled = false;
        if (!res || !res.ok) {
            showCardMessage("tokensMsg", errorText(data, "Could not create the token."), false);
            return;
        }
        // Closed meanwhile: nobody would see it. The token stays in the list.
        if ($("tokensModal").classList.contains("hidden")) return;
        resetTokenForm();
        $("tokenText").value = data.token;
        $("tokenNew").classList.remove("hidden");
        $("tokenText").focus();
        $("tokenText").select();
        loadTokens();
    }

    async function copyFrom(id, done) {
        $(id).select();
        // Without HTTPS browsers offer no clipboard: the text is selected.
        const copied = navigator.clipboard
            ? await navigator.clipboard.writeText($(id).value).then(() => true, () => false)
            : false;
        showToast(copied ? done : "Press Ctrl+C or \u2318C to copy it");
    }

    async function revokeToken(button) {
        const name = button.dataset.name;
        if (!confirm(`Revoke "${name}"? Whatever uses it stops working at once.`)) return;
        button.disabled = true;
        const res = await apiFetch("/user/tokens/" + encodeURIComponent(button.dataset.revoke), {
            method: "DELETE",
        }).catch(() => null);
        // 404: already revoked, in another window.
        if (res && (res.ok || res.status === 404)) {
            hideNewToken();
            loadTokens();
        } else {
            button.disabled = false;
            showCardMessage("tokensMsg", "Could not revoke the token.", false);
        }
    }

    // --- Recent sign-ins (user menu) ------------------------------------------
    const SIGNINS_PAGE = 20;
    const ACCOUNT_EVENTS = {
        "account.created": "Account created",
        "account.email_verified": "Email address confirmed",
        "account.sso_linked": "Single sign-on linked",
        "auth.login": "Signed in",
        "auth.login_failed": "Failed sign-in attempt",
        "auth.logout": "Signed out",
        "auth.password_changed": "Password changed",
        "auth.password_reset_requested": "Password reset requested",
        "auth.password_reset": "Password reset",
        "auth.two_factor_enabled": "Two-step sign-in turned on",
        "auth.two_factor_disabled": "Two-step sign-in turned off",
        "auth.two_factor_reset": "Two-step sign-in reset by an instance admin",
        "auth.recovery_codes_replaced": "New recovery codes created",
        "auth.token_created": "API token created",
        "auth.token_revoked": "API token revoked",
    };

    function openSignins() {
        $("userMenu").classList.add("hidden");
        $("signinsList").innerHTML = "";
        $("signinsModal").classList.remove("hidden");
        $("signinsClose").focus();
        loadSignins();
    }

    function closeSignins() {
        $("signinsModal").classList.add("hidden");
    }

    async function loadSignins() {
        const list = $("signinsList");
        $("signinsMore").disabled = true;
        $("signinsMsg").textContent = "Loading\u2026";
        const params = new URLSearchParams({
            user: localStorage.getItem(EMAIL_KEY) || "",
            category: "account",
            limit: SIGNINS_PAGE,
            offset: list.childElementCount,
        });
        const res = await apiFetch("/audit?" + params).catch(() => null);
        const data = res && res.ok ? await res.json().catch(() => null) : null;
        $("signinsMore").disabled = false;
        $("signinsMsg").textContent = data ? "" : "Could not load your sign-ins.";
        if (!data) return;
        list.insertAdjacentHTML(
            "beforeend",
            data.events
                .map((e) => {
                    const d = e.details || {};
                    const how = d.provider || (d.method === "sso" ? "single sign-on" : "");
                    const time = new Date(e.occurred_at).toLocaleString(undefined, {
                        dateStyle: "medium",
                        timeStyle: "short",
                    });
                    return `<li class="signin${e.action === "auth.login_failed" ? " signin--failed" : ""}">
                        <span>${esc(ACCOUNT_EVENTS[e.action] || e.action)}${how ? ` with ${esc(how)}` : ""}${d.name ? `: ${esc(d.name)}` : ""}</span>
                        <time datetime="${esc(e.occurred_at)}">${esc(time)}</time>
                        ${e.ip ? `<span class="signin__ip">${esc(e.ip)}</span>` : ""}
                    </li>`;
                })
                .join("")
        );
        $("signinsMore").classList.toggle("hidden", list.childElementCount >= data.total);
    }

    function panelDirty() {
        if (!panelState) return false;
        const f = panelState.finding;
        return (
            $("panelStatus").value !== (f.status || "open") ||
            $("panelNotes").value.trim() !== (f.notes || "").trim()
        );
    }

    function updatePanelDirty() {
        $("panelSave").disabled = !panelDirty();
    }

    // Unsaved changes are lost only if the user agrees.
    function mayLeavePanel() {
        return !panelDirty() || confirm("Discard the changes to this vulnerability?");
    }

    function panelAt() {
        return panelSource().list().findIndex((f) => panelKey(f) === panelState.key);
    }

    function markSelected(source, at) {
        document.querySelectorAll(`#${PANEL_SOURCES[source].body} [data-index]`).forEach((row) => {
            row.classList.toggle("is-selected", Number(row.dataset.index) === at);
        });
    }

    function updatePanelNav() {
        const source = panelSource();
        const at = panelAt();
        const prev = at >= 0 ? at - 1 : panelState.index - 1;
        const next = at >= 0 ? at + 1 : panelState.index;
        $("panelPrev").disabled = prev < 0;
        $("panelNext").disabled = next >= source.list().length;
        $("panelPosition").textContent =
            at >= 0 ? `${formatCount(source.first() + at + 1)} of ${formatCount(source.total())}` : "";
        markSelected(panelState.source, at);
    }

    function openPanel(sourceName, index, trigger) {
        const f = PANEL_SOURCES[sourceName].list()[index];
        if (!f) return;
        if (panelIsOpen() && !mayLeavePanel()) return;
        if (panelState && panelState.source !== sourceName) markSelected(panelState.source, -1);
        panelState = { source: sourceName, key: panelKey(f), index, finding: { ...f }, trigger };
        fillPanel(panelState.finding);
        $("panelHistory").innerHTML = '<li class="muted">Loading history&hellip;</li>';
        loadHistory();
        $("findingPanel").classList.remove("hidden");
        $("panelBackdrop").classList.remove("hidden");
        updatePanelNav();
        $("panelTitle").focus();
    }

    function stepPanel(step) {
        const at = panelAt();
        const target = at >= 0 ? at + step : step > 0 ? panelState.index : panelState.index - 1;
        const { body } = panelSource();
        const row = document.querySelector(`#${body} [data-detail="${target}"]`);
        openPanel(panelState.source, target, row || panelState.trigger);
    }

    // Returns false when the user keeps unsaved changes and the panel stays.
    function closePanel({ force = false } = {}) {
        if (!panelIsOpen()) return true;
        if (!force && !mayLeavePanel()) return false;
        const { body } = panelSource();
        const at = panelAt();
        markSelected(panelState.source, -1);
        $("findingPanel").classList.add("hidden");
        $("panelBackdrop").classList.add("hidden");
        panelState = null;
        // Back to the row's details button, found again if the list reloaded.
        const button = at >= 0 && document.querySelector(`#${body} [data-detail="${at}"]`);
        if (button) button.focus();
        return true;
    }

    // After the list reloads: follow the finding, keep what the user is typing.
    function syncPanel(sourceName) {
        if (!panelState || !panelIsOpen() || panelState.source !== sourceName) return;
        const fresh = panelSource().list().find((f) => panelKey(f) === panelState.key);
        if (fresh) {
            const dirty = panelDirty();
            panelState.finding = { ...fresh };
            fillPanel(panelState.finding, { keepForm: dirty });
        }
        updatePanelNav();
    }

    async function savePanel(event) {
        event.preventDefault();
        if (!panelState || !panelDirty()) return;
        const f = panelState.finding;
        const { reload } = panelSource();
        const previous = { status: f.status || "open", notes: f.notes || null };
        const status = $("panelStatus").value;
        const notes = $("panelNotes").value.trim() || null;
        $("panelSave").disabled = true;
        const ok = await patchFindingStatus(f.asset_id, f.cve_id, status, notes);
        if (!ok) {
            updatePanelDirty();
            showToast(`Could not save ${f.cve_id}.`, { error: true });
            return;
        }
        f.status = status;
        f.notes = notes;
        $("panelNotes").value = notes || "";
        updatePanelDirty();
        loadHistory();
        showToast(`${f.cve_id} saved as ${STATUS_LABELS[status] || status}.`, {
            action: "Undo",
            onAction: async () => {
                const restored = await patchFindingStatus(f.asset_id, f.cve_id, previous.status, previous.notes);
                showToast(
                    restored ? `${f.cve_id} restored.` : `Could not restore ${f.cve_id}.`,
                    { error: !restored }
                );
                if (restored && panelState && panelState.key === panelKey(f)) {
                    panelState.finding.status = previous.status;
                    panelState.finding.notes = previous.notes;
                    fillPanel(panelState.finding);
                    loadHistory();
                }
                reload();
            },
        });
        reload();
    }

    function epssText(epss) {
        const pct = (epss * 100).toFixed(1) + "%";
        const cls = epss >= 0.5 ? "epss-strong" : "";
        return `<span class="${cls}">${pct}</span>`;
    }

    // Every vulnerability the current filters match, every page, in the list's order.
    async function exportFindings(format) {
        const params = findingsFilterParams();
        params.set("format", format);
        const res = await apiFetch("/findings/export?" + params).catch(() => null);
        if (!res || !res.ok) {
            showToast("Export failed.", { error: true });
            return;
        }
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "findings." + format;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
    }

    // --- Notifications -----------------------------------------------------
    const CHANNELS = ["slack", "teams", "discord"];
    const clearedChannels = new Set();

    function showNotifMessage(text, ok) {
        const box = $("notifMsg");
        box.className = ok ? "alert--ok" : "alert--error";
        box.textContent = text;
    }

    function renderChannel(channel, configured) {
        $(`notif_${channel}_state`).textContent = configured
            ? "(configured — enter new values to replace it)"
            : clearedChannels.has(channel)
              ? "(will be removed when you save)"
              : "(not set)";
        $(`notif_${channel}_clear`).classList.toggle("hidden", !configured);
    }

    function fillNotifications(settings) {
        $("notifMinSeverity").value = settings.min_severity;
        $("notifAlwaysKev").checked = settings.always_kev;
        $("notifEscalations").checked = settings.escalations;
        $("notifEmailInfo").textContent = settings.email === null
            ? "Alerts on this team's assets are sent to these chats, besides what each member chose for themselves."
            : settings.email_available
            ? `Alerts are always emailed to ${settings.email}.`
            : "Email is not configured on this server: add a chat channel to get alerts.";
        clearedChannels.clear();
        CHANNELS.forEach((c) => {
            $(`notif_${c}`).value = "";
            renderChannel(c, settings[`${c}_configured`]);
        });
        $("notif_telegram_token").value = "";
        $("notif_telegram_chat").value = "";
        renderChannel("telegram", settings.telegram_configured);
    }

    // The account's settings, or the current team's.
    let notifUrl = "/user/notifications";

    async function openNotifications(ofTeam = false) {
        $("userMenu").classList.add("hidden");
        $("notifMsg").className = "hidden";
        notifUrl = ofTeam ? teamPath("/notifications") : "/user/notifications";
        $("notifTitle").textContent = ofTeam ? "Chat channels of the team" : "Notifications";
        const res = await apiFetch(notifUrl).catch(() => null);
        if (!res || !res.ok) {
            showToast("Could not load the notification settings.", { error: true });
            return;
        }
        fillNotifications(await res.json());
        $("notifModal").classList.remove("hidden");
    }

    function closeNotifications() {
        $("notifModal").classList.add("hidden");
    }

    function clearChannel(channel) {
        clearedChannels.add(channel);
        if (channel === "telegram") {
            $("notif_telegram_token").value = "";
            $("notif_telegram_chat").value = "";
        } else {
            $(`notif_${channel}`).value = "";
        }
        renderChannel(channel, false);
    }

    async function saveNotifications(event) {
        event.preventDefault();
        const payload = {
            min_severity: $("notifMinSeverity").value,
            always_kev: $("notifAlwaysKev").checked,
            escalations: $("notifEscalations").checked,
        };
        CHANNELS.forEach((c) => {
            const url = $(`notif_${c}`).value.trim();
            if (url) payload[`${c}_webhook_url`] = url;
            else if (clearedChannels.has(c)) payload[`${c}_webhook_url`] = "";
        });
        const token = $("notif_telegram_token").value.trim();
        const chat = $("notif_telegram_chat").value.trim();
        if (token || chat) {
            payload.telegram_bot_token = token;
            payload.telegram_chat_id = chat;
        } else if (clearedChannels.has("telegram")) {
            payload.telegram_bot_token = "";
            payload.telegram_chat_id = "";
        }
        const res = await apiFetch(notifUrl, {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            showNotifMessage(errorText(data, "Could not save settings"), false);
            return false;
        }
        fillNotifications(data);
        showNotifMessage("Settings saved.", true);
        return false;
    }

    async function testNotifications() {
        const res = await apiFetch(notifUrl + "/test", { method: "POST" });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            showNotifMessage(errorText(data, "Test failed"), false);
            return;
        }
        const results = Object.entries(data.results || {});
        const failed = results.filter(([, ok]) => !ok).map(([name]) => name);
        showNotifMessage(
            failed.length
                ? `Test not delivered to: ${failed.join(", ")}.`
                : `Test sent to: ${results.map(([name]) => name).join(", ")}.`,
            !failed.length
        );
    }

    // --- Change password ---------------------------------------------------
    function showPwdMessage(text, ok) {
        const box = $("pwdMsg");
        box.className = ok ? "alert--ok" : "alert--error";
        box.textContent = text;
    }

    function openPassword() {
        $("userMenu").classList.add("hidden");
        $("pwdForm").reset();
        $("pwdUsername").value = $("userEmailFull").textContent;
        $("pwdMsg").className = "hidden";
        $("pwdSubmit").disabled = false;
        $("pwdModal").classList.remove("hidden");
        $("pwdCurrent").focus();
    }

    function closePassword() {
        $("pwdForm").reset();
        $("pwdModal").classList.add("hidden");
    }

    async function changePassword(event) {
        event.preventDefault();
        if ($("pwdNew").value !== $("pwdConfirm").value) {
            showPwdMessage("The new passwords do not match.", false);
            return;
        }
        $("pwdSubmit").disabled = true;
        try {
            const res = await apiFetch("/user/password", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    current_password: $("pwdCurrent").value,
                    new_password: $("pwdNew").value,
                }),
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) {
                showPwdMessage(errorText(data, "Could not change the password"), false);
                return;
            }
            // The old tokens are now invalid: keep this session on the new pair.
            localStorage.setItem(TOKEN_KEY, data.access_token);
            localStorage.setItem(REFRESH_KEY, data.refresh_token);
            $("pwdForm").reset();
            showPwdMessage("Password changed. Every other session was signed out.", true);
        } finally {
            $("pwdSubmit").disabled = false;
        }
    }

    // --- Two-step sign-in ----------------------------------------------------
    let hasTwoFactor = false;
    let twoFactorRequired = false;
    // Until it is on, the server refuses everything else.
    let mustSetUp = false;
    // What the form does when sent: password, scan, codes, recovery, disable.
    let tfStep = null;

    const TF_STEPS = {
        off: ["", ["tfPasswordField"], "Continue"],
        on: ["", ["tfChoices"], ""],
        setup: ["Confirm with your password and a code from the app you use now, or a recovery code.", ["tfPasswordField", "tfCodeField"], "Continue"],
        scan: ["Scan this with an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password\u2026), then enter the code it shows.", ["tfScan", "tfCodeField"], "Turn on"],
        recovery: ["The recovery codes you have now will stop working.", ["tfPasswordField", "tfCodeField"], "Create new codes"],
        disable: ["Your password alone will be enough to sign in.", ["tfPasswordField", "tfCodeField"], "Turn off"],
        codes: ["Keep these recovery codes somewhere safe, not on this phone. Each one signs you in once without the app. They are not shown again.", ["tfCodes", "tfCopy"], "I saved them"],
    };

    function showTwoFactorStep(step, text) {
        tfStep = step;
        const [hint, fields, submit] = TF_STEPS[step];
        // Accounts that only use single sign-on have no password.
        const shown = fields.filter((id) => id !== "tfPasswordField" || hasPassword);
        ["tfChoices", "tfScan", "tfPasswordField", "tfCodeField", "tfCodes", "tfCopy"].forEach((id) =>
            $(id).classList.toggle("hidden", !shown.includes(id))
        );
        $("tfPassword").required = shown.includes("tfPasswordField");
        $("tfCode").required = shown.includes("tfCodeField");
        $("tfText").textContent = text || hint;
        $("tfSubmit").textContent = submit;
        $("tfSubmit").classList.toggle("hidden", !submit);
        $("tfForm").reset();
        $("tfMsg").className = "hidden";
        const first = shown.includes("tfPasswordField") ? "tfPassword" : shown.includes("tfCodeField") ? "tfCode" : null;
        if (first) $(first).focus();
    }

    async function openTwoFactor() {
        $("userMenu").classList.add("hidden");
        const res = await apiFetch("/user/two-factor").catch(() => null);
        if (!res || !res.ok) {
            showToast("Could not load two-step sign-in.", { error: true });
            return;
        }
        const status = await res.json();
        $("tfModal").classList.remove("hidden");
        $("tfDisable").classList.toggle("hidden", isAdmin || twoFactorRequired);
        if (status.enabled) {
            const left = status.recovery_codes_left;
            showTwoFactorStep("on", `It is on. You have ${left} recovery code${left === 1 ? "" : "s"} left.${twoFactorRequired ? " This server requires it." : isAdmin ? " Instance admins cannot turn it off." : ""}`);
        } else {
            showTwoFactorStep("off", "After your password, you will enter a code from an app on your phone: knowing your password, or reading your email, is no longer enough to get in." + (hasPassword ? " Start with your password." : ""));
        }
    }

    function closeTwoFactor() {
        $("tfForm").reset();
        $("tfQr").removeAttribute("src");
        $("tfSecret").textContent = "";
        $("tfCodes").textContent = "";
        $("tfModal").classList.add("hidden");
        if (hasTwoFactor && !$("setupCard").classList.contains("hidden")) {
            showAuthCard("loginForm");
            enterApp();
        }
    }

    function showRecoveryCodes(codes) {
        $("tfCodes").textContent = codes.join("\n");
        showTwoFactorStep("codes");
    }

    async function submitTwoFactor(event) {
        event.preventDefault();
        if (tfStep === "codes") {
            closeTwoFactor();
            return;
        }
        const code = $("tfCode").value;
        const password = hasPassword ? $("tfPassword").value : null;
        const [url, body] = {
            off: ["/user/two-factor", { password }],
            setup: ["/user/two-factor", { password, code }],
            scan: ["/user/two-factor/confirm", { code }],
            recovery: ["/user/two-factor/recovery-codes", { password, code }],
            disable: ["/user/two-factor/disable", { password, code }],
        }[tfStep];
        $("tfSubmit").disabled = true;
        const res = await sendTeam("POST", url, body);
        $("tfSubmit").disabled = false;
        if (!res.ok) {
            $("tfMsg").className = "alert--error";
            $("tfMsg").textContent = res.error || "Could not change two-step sign-in.";
            return;
        }
        if (tfStep === "off" || tfStep === "setup") {
            $("tfQr").src = res.data.qr;
            $("tfSecret").textContent = res.data.secret.replace(/(.{4})(?=.)/g, "$1 ");
            showTwoFactorStep("scan");
            return;
        }
        if (tfStep === "scan") {
            // Every other session was signed out: keep this one on the new pair.
            localStorage.setItem(TOKEN_KEY, res.data.access_token);
            localStorage.setItem(REFRESH_KEY, res.data.refresh_token);
            $("tfQr").removeAttribute("src");
            $("tfSecret").textContent = "";
        }
        if (tfStep === "disable") {
            closeTwoFactor();
            showToast("Two-step sign-in is off.");
        } else {
            showRecoveryCodes(res.data.recovery_codes);
        }
        await loadProfile();
        if (!$("section-admin").classList.contains("hidden")) loadAdmins();
    }

    // --- Delete account ----------------------------------------------------
    function openDeleteAccount() {
        $("userMenu").classList.add("hidden");
        $("deleteForm").reset();
        $("deleteMsg").className = "hidden";
        $("deleteSubmit").disabled = false;
        $("deleteModal").classList.remove("hidden");
        $("deletePassword").focus();
    }

    function closeDeleteAccount() {
        $("deleteForm").reset();
        $("deleteModal").classList.add("hidden");
    }

    async function deleteAccount(event) {
        event.preventDefault();
        $("deleteSubmit").disabled = true;
        try {
            const res = await apiFetch("/user/delete", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(
                    hasPassword
                        ? { password: $("deletePassword").value }
                        : { confirm_email: $("deleteEmail").value }
                ),
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) {
                const box = $("deleteMsg");
                box.className = "alert--error";
                box.textContent = errorText(data, "Could not delete the account");
                return;
            }
            closeDeleteAccount();
            // The tokens died with the account: just drop them locally.
            localStorage.removeItem(TOKEN_KEY);
            localStorage.removeItem(REFRESH_KEY);
            localStorage.removeItem(EMAIL_KEY);
            forgetTeam();
            setAuthMode("login");
            $("appView").classList.add("hidden");
            $("loginView").classList.remove("hidden");
            showCardMessage("loginNotice", "Your account has been deleted.", true);
        } finally {
            $("deleteSubmit").disabled = false;
        }
    }

    // --- Forgot / reset password -------------------------------------------
    let resetToken = null;

    function showAuthCard(id) {
        ["loginForm", "codeForm", "setupCard", "forgotForm", "resetForm", "teamChooser"].forEach((f) =>
            $(f).classList.toggle("hidden", f !== id)
        );
    }

    function showCardMessage(id, text, ok) {
        const box = $(id);
        box.className = ok ? "alert--ok" : "alert--error";
        box.textContent = text;
    }

    function openForgot(event) {
        event.preventDefault();
        $("forgotForm").reset();
        $("forgotMsg").className = "hidden";
        $("forgotEmail").value = $("loginEmail").value;
        showAuthCard("forgotForm");
        $("forgotEmail").focus();
    }

    function backToLogin(event) {
        event.preventDefault();
        resetToken = null;
        showAuthCard("loginForm");
    }

    async function submitForgot(event) {
        event.preventDefault();
        $("forgotSubmit").disabled = true;
        try {
            const res = await fetch("/auth/forgot-password", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ email: $("forgotEmail").value }),
            });
            const data = await res.json().catch(() => ({}));
            showCardMessage(
                "forgotMsg",
                res.ok ? data.message : errorText(data, "Could not send the reset link"),
                res.ok
            );
        } catch (_) {
            showCardMessage("forgotMsg", "Could not send the reset link", false);
        } finally {
            $("forgotSubmit").disabled = false;
        }
    }

    async function submitReset(event) {
        event.preventDefault();
        if ($("resetPassword").value !== $("resetConfirm").value) {
            showCardMessage("resetMsg", "The passwords do not match.", false);
            return;
        }
        $("resetSubmit").disabled = true;
        try {
            const res = await fetch("/auth/reset-password", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    token: resetToken,
                    new_password: $("resetPassword").value,
                }),
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) {
                showCardMessage("resetMsg", errorText(data, "Could not reset the password"), false);
                return;
            }
            resetToken = null;
            $("resetForm").reset();
            setAuthMode("login");
            showAuthCard("loginForm");
            showCardMessage("loginNotice", data.message, true);
        } catch (_) {
            showCardMessage("resetMsg", "Could not reset the password", false);
        } finally {
            $("resetSubmit").disabled = false;
        }
    }

    // A reset link opens the dashboard with #reset=<token>.
    function openResetLink() {
        const match = location.hash.match(/^#reset=([A-Za-z0-9_-]+)$/);
        if (!match) return false;
        resetToken = match[1];
        history.replaceState(null, "", location.pathname + location.search);
        $("resetMsg").className = "hidden";
        showAuthCard("resetForm");
        return true;
    }

    // --- Registration availability -----------------------------------------
    async function checkRegistration() {
        try {
            const res = await fetch("/auth/registration-status");
            if (!res.ok) return;
            const status = await res.json();
            document.querySelector(".auth-toggle").classList.toggle("hidden", !status.open && !status.admin_sign_up);
            $("forgotLink").classList.toggle("hidden", !status.password_reset);
            renderOidcButtons(status.oidc || []);
        } catch (_) {
            /* leave the toggle visible on error */
        }
    }

    // --- Init --------------------------------------------------------------
    applyTheme(localStorage.getItem(THEME_KEY) || "dark");
    const registrationChecked = checkRegistration();
    document.querySelectorAll(".nav__item").forEach((item) => {
        item.addEventListener("click", (event) => {
            event.preventDefault();
            // The menu opens the whole list, not the last project seen.
            if (item.dataset.section === "projects") projectId = null;
            showSection(item.dataset.section);
        });
    });
    document.querySelectorAll("#themeSegment [data-theme-set]").forEach((b) => {
        b.addEventListener("click", () => setTheme(b.dataset.themeSet));
    });
    document.querySelectorAll("#section-findings th[data-sort]").forEach((th) => {
        th.addEventListener("click", () => sortFindingsBy(th.dataset.sort));
        th.addEventListener("keydown", (event) => {
            if (event.key === "Enter" || event.key === " ") {
                event.preventDefault();
                sortFindingsBy(th.dataset.sort);
            }
        });
    });
    // Overview cards open the matching list, sorted to put it first.
    document.querySelectorAll("#section-overview [data-go]").forEach((card) => {
        card.addEventListener("click", () => {
            // The overview counts every asset: so does the list it opens.
            if (card.dataset.go === "findings") clearAssetFilter();
            if (card.dataset.sortBy) {
                findState.sort = card.dataset.sortBy;
                findState.order = "desc";
                findState.offset = 0;
            }
            showSection(card.dataset.go);
        });
    });

    // Modals close with Escape or a click on the backdrop.
    const MODAL_CLOSERS = {
        assetModal: closeAssetModal,
        sbomModal: closeSbomModal,
        projectModal: closeProjectModal,
        teamModal: closeTeamModal,
        notifModal: closeNotifications,
        pwdModal: closePassword,
        tfModal: closeTwoFactor,
        deleteModal: closeDeleteAccount,
        adminModal: closeAdminChange,
        signinsModal: closeSignins,
        tokensModal: closeTokens,
    };
    Object.entries(MODAL_CLOSERS).forEach(([id, close]) => {
        $(id).addEventListener("mousedown", (event) => {
            if (event.target === event.currentTarget) close();
        });
    });
    document.addEventListener("keydown", (event) => {
        if (event.key !== "Escape") return;
        if (panelIsOpen() && !document.querySelector(".modal-overlay:not(.hidden)")) {
            closePanel();
            return;
        }
        const open = Object.keys(MODAL_CLOSERS).find((id) => !$(id).classList.contains("hidden"));
        if (open) MODAL_CLOSERS[open]();
        else if (!$("userMenu").classList.contains("hidden")) $("userMenu").classList.add("hidden");
        else if (!$("teamMenu").classList.contains("hidden")) {
            setTeamMenu(false);
            $("teamMenuBtn").focus();
        }
        else if (navIsOpen()) {
            setNavOpen(false);
            $("navToggle").focus();
        } else if (selectedKeys.size) selectPage(false);
    });
    document.addEventListener("click", (e) => {
        if (!$("teamSwitch").contains(e.target)) setTeamMenu(false);
        const menu = $("userMenu");
        if (
            menu &&
            !menu.classList.contains("hidden") &&
            !e.target.closest(".usermenu")
        ) {
            menu.classList.add("hidden");
        }
    });

    // Bound here, not inline in the HTML, so the CSP can forbid inline scripts.
    const on = (id, type, handler) => $(id).addEventListener(type, handler);
    on("loginForm", "submit", submitAuth);
    on("authToggleLink", "click", toggleAuthMode);
    on("userMenuBtn", "click", toggleUserMenu);
    on("logoutBtn", "click", () => logout());
    on("overviewRefresh", "click", refreshOverview);
    on("overviewRetry", "click", () => loadOverview());
    on("navToggle", "click", () => setNavOpen(!navIsOpen()));
    // A row opens its details, unless the click was on its link or select.
    on("findingsBody", "click", (event) => {
        const box = event.target.closest("[data-check]");
        const cell = event.target.closest(".cell-select");
        if (box || cell) {
            const input = box || cell.querySelector("[data-check]");
            if (!box) input.checked = !input.checked;
            checkRow(Number(input.dataset.check), input.checked, event.shiftKey);
            return;
        }
        const detail = event.target.closest("[data-detail]");
        if (!detail && event.target.closest("a, select, button, input")) return;
        const row = event.target.closest("tr[data-index]");
        if (!row) return;
        openPanel("findings", Number(row.dataset.index), row.querySelector("[data-detail]"));
    });
    on("urgentList", "click", (event) => {
        const row = event.target.closest("[data-detail]");
        if (row) openPanel("urgent", Number(row.dataset.detail), row);
    });
    on("urgentAll", "click", () => showFindingsWithStatus("open"));
    on("triageLegend", "click", (event) => {
        const row = event.target.closest("[data-status]");
        if (row) showFindingsWithStatus(row.dataset.status);
    });
    on("selectPage", "change", () => selectPage($("selectPage").checked));
    on("bulkApply", "click", applyBulk);
    on("bulkClear", "click", () => {
        selectPage(false);
        $("selectPage").focus();
    });
    on("panelClose", "click", () => closePanel());
    on("panelBackdrop", "click", () => closePanel());
    on("panelPrev", "click", () => stepPanel(-1));
    on("panelNext", "click", () => stepPanel(1));
    on("panelForm", "submit", savePanel);
    on("panelStatus", "change", updatePanelDirty);
    on("panelNotes", "input", updatePanelDirty);
    on("sidebarBackdrop", "click", () => setNavOpen(false));
    // Widening the window past the drawer breakpoint leaves no drawer to close.
    window.matchMedia("(min-width: 901px)").addEventListener("change", (event) => {
        if (event.matches) setNavOpen(false);
    });
    on("findingsRetry", "click", () => loadFindings());
    on("findAssetClear", "click", () => {
        findState.asset = null;
        findState.offset = 0;
        loadFindings();
        $("findSearch").focus();
    });
    on("assetFilter", "input", renderAssets);
    on("assetView", "click", (event) => {
        const button = event.target.closest("[data-view]");
        if (!button || (button.dataset.view === "archived") === assetsArchived) return;
        assetsArchived = !assetsArchived;
        writeRoute();
        loadAssets();
    });
    on("projectImport", "click", () => $("sbomFile").click());
    on("projectsRetry", "click", () => loadProjects());
    on("projectRename", "click", openProjectModal);
    on("projectDelete", "click", deleteProject);
    on("projectForm", "submit", renameProject);
    on("projectModalClose", "click", closeProjectModal);
    on("projectCancel", "click", closeProjectModal);
    document.querySelectorAll("[data-project-sort]").forEach((card) => {
        card.addEventListener("click", () => project && showProjectFindings(card.dataset.projectSort));
    });
    on("findProject", "change", () => {
        findState.project = $("findProject").value || null;
        reloadFindings();
    });
    on("assetAddBtn", "click", () => openAssetModal());
    on("sbomImportBtn", "click", () => $("sbomFile").click());
    on("sbomFile", "change", chooseSbom);
    on("sbomForm", "submit", importSbom);
    on("sbomProject", "input", showSbomHint);
    on("sbomModalClose", "click", closeSbomModal);
    on("sbomCancel", "click", closeSbomModal);
    on("findSearch", "input", searchFindings);
    on("findSeverity", "change", reloadFindings);
    on("findStatus", "change", () => {
        syncSuppressedToggle();
        reloadFindings();
    });
    on("findSuppressed", "change", () => {
        suppressedChoice = $("findSuppressed").checked;
        reloadFindings();
    });
    on("findRefresh", "click", refreshFindings);
    on("findPrev", "click", () => pageFindings(-1));
    on("findNext", "click", () => pageFindings(1));
    on("findPages", "click", (event) => {
        const btn = event.target.closest("button[data-page]");
        if (btn) goToFindingsPage(Number(btn.dataset.page));
    });
    on("historyKind", "click", (event) => {
        const b = event.target.closest("[data-kind]");
        if (!b || b.dataset.kind === historyKind) return;
        historyKind = b.dataset.kind;
        writeRoute();
        loadChanges();
    });
    on("historyList", "click", (event) => {
        const more = event.target.closest("[data-more]");
        if (more) loadChangeEvents(more.closest(".change-events"), Number(more.dataset.more));
        const line = event.target.closest("button[data-change]");
        if (line) toggleChange(line);
    });
    on("historyMore", "click", () => loadChanges(true));
    on("historyRetry", "click", () => loadChanges($("historyList").childElementCount > 0));
    on("tokensBtn", "click", openTokens);
    on("tokensClose", "click", closeTokens);
    on("tokenForm", "submit", createToken);
    on("tokenTeam", "change", showTokenPermissions);
    on("tokenCopy", "click", () => copyFrom("tokenText", "Token copied"));
    on("tokensList", "click", (event) => {
        const button = event.target.closest("[data-revoke]");
        if (button) revokeToken(button);
    });
    on("signinsBtn", "click", openSignins);
    on("signinsClose", "click", closeSignins);
    on("signinsMore", "click", loadSignins);
    on("exportCsv", "click", () => exportFindings("csv"));
    on("exportJson", "click", () => exportFindings("json"));
    on("assetModalClose", "click", closeAssetModal);
    on("assetCancel", "click", closeAssetModal);
    on("assetForm", "submit", submitAsset);
    on("notifBtn", "click", () => openNotifications());
    on("teamMenuBtn", "click", () => setTeamMenu($("teamMenu").classList.contains("hidden")));
    on("teamMenuList", "click", (event) => {
        const button = event.target.closest("[data-team]");
        if (!button) return;
        setTeamMenu(false);
        $("teamMenuBtn").focus();
        if (button.dataset.team !== (team && team.id)) openTeam(button.dataset.team);
    });
    on("teamChooserOut", "click", (event) => {
        event.preventDefault();
        logout();
    });
    on("adminRetry", "click", loadAdmins);
    on("adminUsers", "click", (event) => {
        const button = event.target.closest("[data-account]");
        if (button) openAdminChange({ action: "remove", account: button.dataset.account, email: button.dataset.email });
    });
    on("newTeamBtn", "click", () => openTeamModal(false));
    on("teamRename", "click", () => openTeamModal(true));
    on("teamModalClose", "click", closeTeamModal);
    on("teamCancel", "click", closeTeamModal);
    on("teamForm", "submit", submitTeam);
    on("teamNotifBtn", "click", () => openNotifications(true));
    on("teamLeave", "click", leaveTeam);
    on("teamDelete", "click", deleteTeam);
    on("teamRetry", "click", loadTeam);
    on("inviteForm", "submit", sendInvite);
    on("inviteCopy", "click", () => copyFrom("inviteLink", "Link copied"));
    on("teamMembers", "change", (event) => changeRole(event.target));
    on("section-team", "click", (event) => {
        const b = event.target.closest("button");
        if (!b) return;
        const { remove, uninvite, teamToken, name } = b.dataset;
        const id = encodeURIComponent(remove || uninvite || teamToken || "");
        if (remove) deleteFromTeam(b, "/members/" + id, `Remove ${name} from the team? Their API tokens for it stop working.`);
        else if (uninvite) deleteFromTeam(b, "/invitations/" + id);
        else if (teamToken) deleteFromTeam(b, "/tokens/" + id, `Revoke "${name}"? Whatever uses it stops working at once.`);
    });
    on("notifClose", "click", closeNotifications);
    on("notifCancel", "click", closeNotifications);
    on("notifForm", "submit", saveNotifications);
    on("notifTest", "click", testNotifications);
    CHANNELS.forEach((c) => on(`notif_${c}_clear`, "click", () => clearChannel(c)));
    on("notif_telegram_clear", "click", () => clearChannel("telegram"));
    on("pwdBtn", "click", openPassword);
    on("pwdClose", "click", closePassword);
    on("pwdCancel", "click", closePassword);
    on("pwdForm", "submit", changePassword);
    on("forgotLink", "click", openForgot);
    on("forgotBack", "click", backToLogin);
    on("forgotForm", "submit", submitForgot);
    on("resetBack", "click", backToLogin);
    on("resetForm", "submit", submitReset);
    on("resendVerifyLink", "click", resendVerification);
    on("deleteAccountBtn", "click", openDeleteAccount);
    on("deleteClose", "click", closeDeleteAccount);
    on("setupStart", "click", openTwoFactor);
    on("setupLogout", "click", (event) => {
        event.preventDefault();
        logout();
    });
    on("resetAdd", "submit", (event) => {
        event.preventDefault();
        openAdminChange({ action: "reset", email: $("resetEmail").value.trim() });
    });
    on("adminAdd", "submit", (event) => {
        event.preventDefault();
        openAdminChange({ action: "add", email: $("adminAddEmail").value.trim().toLowerCase() });
    });
    on("claimAdminBtn", "click", () => {
        $("userMenu").classList.add("hidden");
        openAdminChange({ action: "claim" });
    });
    on("adminResend", "click", (event) => {
        event.preventDefault();
        sendAdminCode();
    });
    on("codeForm", "submit", submitCode);
    on("codeBack", "click", (event) => {
        event.preventDefault();
        endCode();
    });
    on("tfBtn", "click", openTwoFactor);
    on("adminSetup", "click", openTwoFactor);
    on("tfClose", "click", closeTwoFactor);
    on("tfForm", "submit", submitTwoFactor);
    on("tfChoices", "click", (event) => {
        const button = event.target.closest("[data-tf]");
        if (button) showTwoFactorStep(button.dataset.tf);
    });
    on("tfCopy", "click", async () => {
        await navigator.clipboard.writeText($("tfCodes").textContent);
        showToast("Recovery codes copied.");
    });
    on("adminClose", "click", closeAdminChange);
    on("adminCancel", "click", closeAdminChange);
    on("adminForm", "submit", changeAdmin);
    on("deleteCancel", "click", closeDeleteAccount);
    on("deleteForm", "submit", deleteAccount);

    if (!openResetLink()) {
        (async () => {
            if (await openOidcLink()) return;
            if (await openInviteLink()) return;
            if (!(await openVerifyLink()) && token()) enterApp();
        })();
    }
})();
