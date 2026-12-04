import { apiGet, apiPost, readJson, AuthError } from '../api.js';
import { showActionToast } from '../ui.js';
import { DEV_MODE, mockDelay } from '../dev-mocks.js';
import { isAltstream } from '../platform.js';
import { t, getLanguage } from '../i18n.js';

// Import from Twitch (AltStream channels only). The button asks the API for the address that
// starts the Twitch sign-in; the copy happens on the server once the owner has signed in, and the
// browser comes back to this page with `?import=ok|failed` in the address.

let importBtn;
let importMessageEl;

function setImportMessage(text, type = 'muted') {
    importMessageEl.textContent = text;
    importMessageEl.className = `wc-aside-note text-${type}`;
}

export function initImport() {
    importBtn = document.getElementById('import-twitch-btn');
    importMessageEl = document.getElementById('import-message');
    if (!importBtn) return;

    importBtn.addEventListener('click', async () => {
        if (!confirm(t('confirm.importTwitch', {},
            'Copy the setup of your Twitch channel to this channel? You must sign in with Twitch. The dashboard does not change your Twitch channel. You can do this one time.'))) {
            return;
        }

        importBtn.disabled = true;
        setImportMessage(t('status.importStarting', {}, 'Opening Twitch…'));

        if (DEV_MODE) {
            await mockDelay(500);
            importBtn.disabled = false;
            setImportMessage(t('status.importDev', {}, 'Dev mode: on the live site, this button opens Twitch.'), 'success');
            return;
        }

        try {
            const res = await apiPost('/api/import/twitch/start');
            const data = await readJson(res);
            if (data.success && data.url) {
                window.location.href = data.url;
                return;
            }
            importBtn.disabled = false;
            setImportMessage(data.message || t('toast.importStartFailed', {}, 'The import did not start. Try again.'), 'danger');
        } catch (error) {
            importBtn.disabled = false;
            if (error instanceof AuthError) return;
            console.error('Error starting the Twitch import:', error);
            setImportMessage(t('toast.networkError', {}, 'Network error. Try again.'), 'danger');
        }
    });
}

/**
 * Shows whether this channel already imported, and turns the button off when it did. With
 * `keepMessage`, the message on the page stays: it is the result of the import that just ran.
 */
export async function loadImportState({ keepMessage = false } = {}) {
    if (!importBtn || !isAltstream()) return;
    if (DEV_MODE) return;

    try {
        const res = await apiGet('/api/import/twitch');
        const data = await readJson(res);
        if (data.success && data.imported) {
            importBtn.disabled = true;
            if (keepMessage) return;
            const when = data.at ? new Date(data.at).toLocaleDateString(getLanguage()) : '';
            setImportMessage(when
                ? t('status.importedOn', { date: when }, `You imported a Twitch channel on ${when}.`)
                : t('status.imported', {}, 'You already imported a Twitch channel.'));
        }
    } catch (error) {
        if (!(error instanceof AuthError)) console.error('Error loading the import state:', error);
    }
}

/**
 * Reads the result that the server put in the address, shows it, and takes it out of the address.
 * @returns {'ok'|'failed'|null} The result that it showed, or null when the address had none.
 */
export function showImportResult() {
    if (!importMessageEl) return null;
    const params = new URLSearchParams(window.location.search);
    const outcome = params.get('import');
    if (!outcome) return null;

    let text;
    let type;
    if (outcome === 'ok') {
        const copied = Number(params.get('copied')) || 0;
        const skipped = Number(params.get('skipped')) || 0;
        text = t('toast.importDone', { copied, skipped },
            `Import done. The dashboard copied ${copied} items and skipped ${skipped} that already existed.`);
        type = 'success';
        importBtn.disabled = true;
    } else {
        switch (params.get('reason')) {
            case 'expired': text = t('toast.importExpired', {}, 'The import link expired. Select the button again.'); break;
            case 'denied': text = t('toast.importDenied', {}, 'You did not allow the Twitch sign-in. Nothing was copied.'); break;
            case 'already_imported': text = t('toast.importAlready', {}, 'You already imported a Twitch channel.'); break;
            case 'channel_missing': text = t('toast.importMissing', {}, 'This channel is not set up for the import. Sign in again.'); break;
            default: text = t('toast.importFailed', {}, 'The import failed. Nothing was changed. Try again.');
        }
        type = 'danger';
    }

    setImportMessage(text, type);
    showActionToast(text, type === 'success' ? 'success' : 'danger', 8000);

    for (const key of ['import', 'copied', 'skipped', 'reason']) params.delete(key);
    const query = params.toString();
    window.history.replaceState({}, '', window.location.pathname + (query ? `?${query}` : '') + window.location.hash);
    return outcome === 'ok' ? 'ok' : 'failed';
}
