import { apiGet, getToken, setToken, readJson } from './api.js';
import { t, initI18n } from './i18n.js';
import { showActionToast, setupNumericInputs } from './ui.js';
import { DEV_MODE, mockUser, mockAuthStatus } from './dev-mocks.js';
import { setPlatformStatus, applyPlatformToPage } from './platform.js';
import { initImport, loadImportState, showImportResult } from './sections/import.js';
import { initBotStatus, updateBotStatusUI } from './sections/bot-status.js';
import { initBuiltInCommands, loadCommandSettings } from './sections/built-in-commands.js';
import { initAutoChat, loadAndApplyAutoChatConfig } from './sections/auto-chat.js';
import { initCustomCommands, loadCustomCommands } from './sections/custom-commands.js';
import { initTimers, loadTimers } from './sections/timers.js';
import { initCheckin, loadCheckinSettings } from './sections/checkin.js';
import { initPersona, loadPersona } from './sections/persona.js';
import { initBotLanguage, loadBotLanguage } from './sections/bot-language.js';
import { initGames, loadGames, renderGameSwitches } from './sections/games.js';
import { initTimedGames, loadTimedGames } from './sections/timed-games.js';
import { initResponseStyle, loadResponseStyle } from './sections/response-style.js';
import { initTabs } from './vendor/wc-tabs.js';

let twitchUsernameEl;
let channelNameStatusEl;
let loggedInUser = null;

async function reloadAllConfigs() {
    await Promise.all([
        loadAndApplyAutoChatConfig(),
        loadCommandSettings(),
        loadCustomCommands(),
        loadTimers(),
        loadCheckinSettings(),
        loadPersona(),
        loadBotLanguage(),
        loadGames(),
        loadTimedGames(),
        loadResponseStyle()
    ]);
}

/**
 * Asks the server which platform this session belongs to and what that platform can do, and
 * shapes the page to match. An AltStream session is also checked against its bot token here: when
 * the streamer removed the token in AltStream, the server answers 401 with a code, and the
 * dashboard signs out and says why.
 * @returns {Promise<boolean>} False when the session ended and the page is leaving.
 */
async function loadPlatform() {
    try {
        const res = await apiGet('/api/auth/status');
        const data = await readJson(res);

        if (res.status === 401 && typeof data.code === 'string' && data.code.startsWith('altstream_token_')) {
            localStorage.removeItem('twitch_user_login');
            localStorage.removeItem('twitch_user_id');
            setToken(null);
            window.location.href = `index.html?reason=${encodeURIComponent(data.code)}`;
            return false;
        }

        // Every answer carries the platform, including a Twitch one that needs a new login. A
        // failure with no platform in it leaves the page as the Twitch page it always was.
        setPlatformStatus(data);
    } catch (error) {
        console.error('Could not read the platform from the server:', error);
    }
    applyPlatformToPage();
    return true;
}

async function initializeDashboard() {
    const userLoginFromStorage = localStorage.getItem('twitch_user_login');
    const userIdFromStorage = localStorage.getItem('twitch_user_id');

    // DEV MODE: Mock user data
    if (DEV_MODE) {
        loggedInUser = mockUser;
        setToken('dev_token');
        localStorage.setItem('twitch_user_login', loggedInUser.login);
        localStorage.setItem('twitch_user_id', loggedInUser.id);
        
        twitchUsernameEl.textContent = loggedInUser.displayName;
        channelNameStatusEl.textContent = loggedInUser.login;
        setPlatformStatus(mockAuthStatus);
        applyPlatformToPage();
        updateBotStatusUI(true);
        await reloadAllConfigs();
        showImportResult();
        return;
    }

    if (userLoginFromStorage && userIdFromStorage) {
        loggedInUser = { login: userLoginFromStorage, id: userIdFromStorage, displayName: userLoginFromStorage };
        twitchUsernameEl.textContent = loggedInUser.displayName;
        channelNameStatusEl.textContent = loggedInUser.login;

        if (!getToken()) {
            console.warn("No session token found, redirecting to login");
            showActionToast(t('toast.missingToken', {}, 'Authentication token is missing. Sign in again.'), 'danger', 0);
            setTimeout(() => window.location.href = 'index.html', 2000);
            return;
        }

        if (!(await loadPlatform())) return;

        try {
            console.log("Dashboard: Fetching bot status and configs in parallel");
            const [statusRes] = await Promise.all([
                apiGet('/api/bot/status'),
                reloadAllConfigs()
            ]);

            if (!statusRes.ok) {
                if (statusRes.status === 401) {
                    showActionToast(t('toast.sessionExpired', {}, 'Your session expired or is not active. Sign in again.'), 'danger', 0);
                    return;
                }
                const errorData = await statusRes.json().catch(() => ({ message: statusRes.statusText }));
                throw new Error(t('toast.botStatusFailed', { message: errorData.message || statusRes.statusText },
                    `Failed to get bot status: ${errorData.message || statusRes.statusText}`));
            }
            const statusData = await statusRes.json();

            if (statusData.success) {
                updateBotStatusUI(statusData.isActive);
                // After a good import the page already knows the state, so it asks for nothing.
                // After a failed one it still asks, to turn the button off for a channel that
                // imported before, but it keeps the failure message.
                const importResult = showImportResult();
                if (importResult !== 'ok') loadImportState({ keepMessage: importResult === 'failed' });
            } else {
                // statusData.message is server-authored and still English.
                showActionToast(t('toast.errorPrefix', { message: statusData.message }, `Error: ${statusData.message}`), 'danger', 0);
                const botStatusEl = document.getElementById('bot-status');
                if (botStatusEl) botStatusEl.textContent = t('common.error', {}, 'Error');
            }
        } catch (error) {
            console.error('Error fetching bot status:', error);
            showActionToast(t('toast.loadBotStatusFailed', { message: error.message },
                'Failed to load bot status. ' + error.message), 'danger', 0);
            const botStatusEl = document.getElementById('bot-status');
            if (botStatusEl) botStatusEl.textContent = t('common.error', {}, 'Error');
        }
    } else {
        // Not logged in or info missing, redirect to index.html
        window.location.href = 'index.html';
    }
}

document.addEventListener('DOMContentLoaded', async () => {
    // Before the catalog loads, so a #games link does not show the first tab for a moment.
    initTabs(document.querySelector('.nav-tabs[role="tablist"]'));

    // 0. Catalog first. Every section below renders text through t(), so the strings have to be
    //    available before the first paint rather than after it.
    await initI18n();

    // 1. Grab top-level DOM elements
    twitchUsernameEl = document.getElementById('twitch-username');
    channelNameStatusEl = document.getElementById('channel-name-status');

    // 2. Initialize all section modules
    initBotStatus({
        onBotAdded: async () => {
            await reloadAllConfigs();
        },
        onBotRemoved: async () => {
            await loadCommandSettings();
        },
        onLogout: () => {
            loggedInUser = null;
        }
    });

    initBuiltInCommands({ onCommandsLoaded: renderGameSwitches });
    initAutoChat();
    initCustomCommands();
    initTimers();
    initCheckin();
    initPersona();
    initBotLanguage();
    initGames();
    initTimedGames();
    initResponseStyle();
    initImport();

    // Setup global UI listeners
    setupNumericInputs();

    // translatePage() only rewrites markup carrying data-i18n. The command, timer and custom
    // command lists are built in JS, so after a language switch they would keep the old language
    // until the next reload. Registered here, after the initial initI18n() above has already
    // dispatched once, so this only fires on an actual switch.
    document.addEventListener('i18n:changed', () => {
        if (!loggedInUser) return; // nothing rendered yet
        reloadAllConfigs().catch(err =>
            console.error('Failed to re-render sections after a language change:', err));
    });

    // 3. Start dashboard initialization
    initializeDashboard();
});
