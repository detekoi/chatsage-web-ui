// Sign-in with an AltStream bot token (index.html). The token goes to the dashboard API once. The
// API answers with a session token, which this page stores the same way auth-complete.html does,
// and the page moves on to the dashboard. The page never keeps or logs the token.

import { API_BASE_URL } from './api.js';
import { t, getLanguage } from './i18n.js';

const toggleBtn = document.getElementById('altstreamToggleBtn');
const form = document.getElementById('altstreamForm');
const tokenInput = document.getElementById('altstreamToken');
const submitBtn = document.getElementById('altstreamSubmitBtn');
const errorEl = document.getElementById('loginError');

function showError(message) {
    errorEl.textContent = message;
}

// What the API says in `code`, as text for a person. The server also sends a localized `message`,
// which is preferred. These cover a network failure or a server that sent only a code.
function messageForCode(code) {
    switch (code) {
        case 'altstream_token_revoked':
            return t('page.altstreamTokenRevoked', {}, 'AltStream no longer accepts this token. In AltStream, open Settings, then Channel Bots, and select Generate Bot Token. Then sign in again with the new token.');
        case 'altstream_token_missing':
            return t('page.altstreamTokenMissing', {}, 'The dashboard has no AltStream token for your channel. Sign in again with a bot token.');
        default:
            return '';
    }
}

// The name of the toggle stays "Show token". aria-pressed carries the state.
const tokenToggle = document.getElementById('altstreamTokenToggle');
if (tokenToggle && tokenInput) {
    tokenToggle.addEventListener('click', () => {
        const show = tokenInput.type === 'password';
        tokenInput.type = show ? 'text' : 'password';
        tokenToggle.setAttribute('aria-pressed', String(show));
    });
}

if (toggleBtn && form) {
    toggleBtn.addEventListener('click', () => {
        const open = form.hidden;
        form.hidden = !open;
        toggleBtn.setAttribute('aria-expanded', String(open));
        if (open) tokenInput.focus();
    });

    form.addEventListener('submit', async (event) => {
        event.preventDefault();
        showError('');

        const token = tokenInput.value.trim();
        if (!token) {
            showError(t('page.altstreamTokenRequired', {}, 'Paste your AltStream bot token.'));
            tokenInput.focus();
            return;
        }

        submitBtn.disabled = true;
        submitBtn.classList.add('is-busy');
        try {
            const res = await fetch(`${API_BASE_URL}/auth/altstream/token`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-Locale': getLanguage() },
                body: JSON.stringify({ token }),
            });
            let data = {};
            try { data = await res.json(); } catch { /* a non-JSON body: use the generic message */ }

            if (!res.ok || !data.success || !data.session_token) {
                showError(data.message || messageForCode(data.code) || t('page.signInFailed', {}, 'Sign-in failed.'));
                return;
            }

            tokenInput.value = '';
            localStorage.setItem('twitch_user_login', data.user_login);
            localStorage.setItem('twitch_user_id', data.user_id);
            localStorage.setItem('app_session_token', data.session_token);
            window.location.href = 'dashboard.html';
        } catch (error) {
            console.error('AltStream sign-in failed:', error.name);
            showError(t('page.networkError', {}, 'Network error. Try again.'));
        } finally {
            submitBtn.disabled = false;
            submitBtn.classList.remove('is-busy');
        }
    });
}

// The dashboard sends a person back here with a reason when AltStream stopped accepting the token.
// The text is built again whenever the catalog is applied, so it follows the language on screen.
const reason = new URLSearchParams(window.location.search).get('reason');
function showReason() {
    const text = messageForCode(reason);
    if (text) showError(text);
}
if (reason) {
    showReason();
    // Only an AltStream reason has text. Open the form so the person can paste a new token.
    if (messageForCode(reason) && form && toggleBtn) {
        form.hidden = false;
        toggleBtn.setAttribute('aria-expanded', 'true');
    }
    document.addEventListener('i18n:changed', showReason);
}
