import { apiGet, apiPut, apiDelete, getToken, readJson } from '../api.js';
import { showActionToast, setSuccessMessage, setupChipInsertion } from '../ui.js';
import { DEV_MODE, mockDelay, mockRewards } from '../dev-mocks.js';
import { isAltstream } from '../platform.js';
import { setupPreview } from '../preview.js';
import { t } from '../i18n.js';

let checkinLoadingEl;
let checkinEnabledEl;
let checkinTitleEl;
let checkinCostEl;
let checkinResponseEl;
let checkinAiToggleEl;
let checkinAiPromptGroupEl;
let checkinAiPromptEl;
let checkinSaveBtn;
let checkinDeleteBtn;
let checkinMsgEl;
let checkinConfigFieldsEl;
let checkinResponseGroupEl;
let checkinPreview = null;
let checkinRewardEl;
let checkinRewardRefreshBtn;
let checkinRewardStatusEl;

function setCheckinMessage(text, type = 'muted') {
    checkinMsgEl.textContent = text;
    checkinMsgEl.className = `text-${type} mt-2 mb-0`;
}

export function initCheckin() {
    checkinLoadingEl = document.getElementById('checkin-loading');
    checkinEnabledEl = document.getElementById('checkin-enabled');
    checkinTitleEl = document.getElementById('checkin-title');
    checkinCostEl = document.getElementById('checkin-cost');
    checkinResponseEl = document.getElementById('checkin-response');
    checkinAiToggleEl = document.getElementById('checkin-ai-toggle');
    checkinAiPromptGroupEl = document.getElementById('checkin-ai-prompt-group');
    checkinAiPromptEl = document.getElementById('checkin-ai-prompt');
    checkinSaveBtn = document.getElementById('checkin-save-btn');
    checkinDeleteBtn = document.getElementById('checkin-delete-btn');
    checkinMsgEl = document.getElementById('checkin-msg');
    checkinConfigFieldsEl = document.getElementById('checkin-config-fields');
    checkinResponseGroupEl = document.getElementById('checkin-response-group');
    checkinRewardEl = document.getElementById('checkin-reward');
    checkinRewardRefreshBtn = document.getElementById('checkin-reward-refresh');
    checkinRewardStatusEl = document.getElementById('checkin-reward-status');

    // Check-in AI toggle: show AI prompt OR response template (not both)
    checkinAiToggleEl.addEventListener('change', updateCheckinAiVisibility);

    // Check-in enable toggle: collapse/expand config fields
    checkinEnabledEl.addEventListener('change', updateCheckinConfigVisibility);

    // Wire up variable chip insertion
    setupChipInsertion('.checkin-chips', checkinResponseEl);
    setupChipInsertion('.checkin-ai-chips', checkinAiPromptEl);

    // "Preview" runs a sample check-in inference; hidden while AI mode is off.
    checkinPreview = setupPreview({
        kind: 'checkin',
        button: document.getElementById('checkin-preview-btn'),
        panel: document.getElementById('checkin-preview'),
        promptInput: checkinAiPromptEl,
        toggle: checkinAiToggleEl,
        setMessage: setCheckinMessage,
    });

    // AltStream: the streamer picks a reward they made in AltStream. Nothing is created for them.
    checkinRewardRefreshBtn.addEventListener('click', () => loadRewards(checkinRewardEl.value));

    checkinSaveBtn.addEventListener('click', saveCheckinSettings);
    checkinDeleteBtn.addEventListener('click', deleteCheckinReward);
}

/**
 * Fills the reward list from AltStream and selects `selectedId`. A saved reward stays in the list,
 * marked, when AltStream no longer lists it and when the list did not load. The saved choice is
 * then not lost silently, and a later save does not clear it.
 */
async function loadRewards(selectedId = '') {
    checkinRewardRefreshBtn.disabled = true;
    checkinRewardStatusEl.textContent = t('status.rewardsLoading', {}, 'Loading your AltStream rewards…');

    let rewards = [];
    let failed = false;

    if (DEV_MODE) {
        await mockDelay(300);
        rewards = mockRewards;
    } else {
        try {
            const res = await apiGet('/api/checkin/rewards');
            const data = await readJson(res);
            if (data.success && Array.isArray(data.rewards)) rewards = data.rewards;
            else failed = true;
        } catch (error) {
            console.error('Error loading AltStream rewards:', error);
            failed = true;
        }
    }

    checkinRewardEl.replaceChildren();
    const none = document.createElement('option');
    none.value = '';
    none.textContent = t('page.checkin.rewardNone', {}, 'Choose a reward');
    checkinRewardEl.appendChild(none);

    for (const reward of rewards) {
        const option = document.createElement('option');
        option.value = reward.id;
        option.textContent = reward.cost != null
            ? t('page.checkin.rewardOption', { name: reward.name, cost: reward.cost }, `${reward.name} (${reward.cost} points)`)
            : reward.name;
        checkinRewardEl.appendChild(option);
    }

    if (selectedId && !rewards.some(reward => reward.id === selectedId)) {
        const missing = document.createElement('option');
        missing.value = selectedId;
        missing.textContent = failed
            ? t('page.checkin.rewardNotLoaded', {}, 'Saved reward (the list did not load)')
            : t('page.checkin.rewardMissing', {}, 'Saved reward (not in the list)');
        checkinRewardEl.appendChild(missing);
    }
    checkinRewardEl.value = selectedId || '';

    checkinRewardRefreshBtn.disabled = false;
    if (failed) {
        checkinRewardStatusEl.textContent = t('status.rewardsFailed', {}, 'The rewards did not load. Select Refresh list to try again.');
    } else if (rewards.length === 0) {
        checkinRewardStatusEl.textContent = t('status.rewardsEmpty', {}, 'AltStream lists no rewards for your channel. Create a reward in AltStream, then select Refresh list.');
    } else {
        checkinRewardStatusEl.textContent = t('status.rewardsLoaded', { count: rewards.length }, `${rewards.length} rewards loaded.`);
    }
}

function updateCheckinAiVisibility() {
    const aiOn = checkinAiToggleEl.checked;
    checkinResponseGroupEl.style.display = aiOn ? 'none' : 'block';
    checkinAiPromptGroupEl.style.display = aiOn ? 'block' : 'none';
    // The toggle is also set programmatically on load, which fires no change event.
    checkinPreview?.sync();
}

function updateCheckinConfigVisibility() {
    checkinConfigFieldsEl.style.display = checkinEnabledEl.checked ? 'block' : 'none';
}

function updateCheckinDeleteBtn(rewardId) {
    checkinDeleteBtn.style.display = rewardId ? 'inline-block' : 'none';
}

export async function loadCheckinSettings() {
    if (!getToken()) return;
    checkinLoadingEl.style.display = 'block';

    if (DEV_MODE) {
        await mockDelay(300);
        checkinLoadingEl.style.display = 'none';
        checkinEnabledEl.checked = false;
        checkinTitleEl.value = 'Daily Check-In';
        checkinCostEl.value = 100;
        checkinResponseEl.value = '$(user) checked in! Day #$(checkin_count) 🎉';
        checkinAiToggleEl.checked = false;
        checkinAiPromptEl.value = '';
        updateCheckinDeleteBtn(null);
        updateCheckinConfigVisibility();
        updateCheckinAiVisibility();
        if (isAltstream()) await loadRewards('');
        return;
    }

    try {
        const res = await apiGet('/api/checkin');
        const data = await readJson(res);
        checkinLoadingEl.style.display = 'none';

        if (data.success && data.config) {
            checkinEnabledEl.checked = !!data.config.enabled;
            checkinTitleEl.value = data.config.title || 'Daily Check-In';
            checkinCostEl.value = data.config.cost || 100;
            checkinResponseEl.value = data.config.responseTemplate || '';
            checkinAiToggleEl.checked = !!data.config.useAi;
            checkinAiPromptEl.value = data.config.aiPrompt || '';
            updateCheckinAiVisibility();
            updateCheckinDeleteBtn(data.config.rewardId);
            updateCheckinConfigVisibility();
            if (isAltstream()) await loadRewards(data.config.altstreamRewardId || '');
        }
    } catch (error) {
        console.error('Error loading check-in settings:', error);
        checkinLoadingEl.style.display = 'none';
    }
}

async function saveCheckinSettings() {
    if (!getToken()) return;

    const altstream = isAltstream();
    const cost = parseInt(checkinCostEl.value, 10);
    // On AltStream the reward's name and price belong to AltStream, so there is no cost to check.
    if (!altstream && (isNaN(cost) || cost < 1 || cost > 999999)) {
        checkinMsgEl.textContent = t('validation.checkinCost', {}, 'Cost must be between 1 and 999999 points.');
        checkinMsgEl.className = 'text-danger mt-2 mb-0';
        return;
    }

    checkinMsgEl.textContent = t('status.saving', {}, 'Saving…');
    checkinMsgEl.className = 'text-muted mt-2 mb-0';

    const body = altstream
        ? {
            enabled: checkinEnabledEl.checked,
            altstreamRewardId: checkinRewardEl.value,
            responseTemplate: checkinResponseEl.value,
            useAi: checkinAiToggleEl.checked,
            aiPrompt: checkinAiPromptEl.value,
        }
        : {
            enabled: checkinEnabledEl.checked,
            title: checkinTitleEl.value.trim() || 'Daily Check-In',
            cost,
            responseTemplate: checkinResponseEl.value,
            useAi: checkinAiToggleEl.checked,
            aiPrompt: checkinAiPromptEl.value,
        };

    if (DEV_MODE) {
        await mockDelay(300);
        setSuccessMessage(checkinMsgEl, t('status.savedDevShort', {}, 'Saved (dev mode)'));
        checkinMsgEl.className = 'text-success mt-2 mb-0';
        return;
    }

    try {
        const res = await apiPut('/api/checkin', body);
        const data = await readJson(res);

        if (data.success) {
            setSuccessMessage(checkinMsgEl, data.message || t('toast.checkinSavedShort', {}, 'Check-in settings saved!'));
            checkinMsgEl.className = 'text-success mt-2 mb-0';
            showActionToast(data.message || t('toast.checkinSaved', {}, 'Daily check-in settings saved.'), 'success');
            // Update delete button visibility from returned config
            if (data.config?.rewardId) updateCheckinDeleteBtn(data.config.rewardId);
        } else {
            checkinMsgEl.textContent = data.message || t('toast.saveSettingsFailed', {}, 'Failed to save settings.');
            checkinMsgEl.className = 'text-danger mt-2 mb-0';
            if (data.needsReAuth) {
                showActionToast(t('toast.checkinReauth', {}, 'Sign in again to manage Channel Point rewards.'), 'danger', 0);
            }
        }
    } catch (error) {
        console.error('Error saving check-in settings:', error);
        checkinMsgEl.textContent = t('toast.networkError', {}, 'Network error. Try again.');
        checkinMsgEl.className = 'text-danger mt-2 mb-0';
    }
}

async function deleteCheckinReward() {
    if (!getToken()) return;
    if (!confirm(t('confirm.deleteCheckin', {}, 'Delete the Daily Check-In reward from your channel? You cannot undo this action.'))) return;

    checkinMsgEl.textContent = t('status.deleting', {}, 'Deleting…');
    checkinMsgEl.className = 'text-muted mt-2 mb-0';

    if (DEV_MODE) {
        await mockDelay(300);
        setSuccessMessage(checkinMsgEl, t('toast.rewardDeletedDev', {}, 'Reward deleted (dev mode)'));
        checkinMsgEl.className = 'text-success mt-2 mb-0';
        checkinEnabledEl.checked = false;
        updateCheckinDeleteBtn(null);
        showActionToast(t('toast.checkinDeleted', {}, 'Check-in reward deleted.'), 'success');
        return;
    }

    try {
        const res = await apiDelete('/api/checkin');
        const data = await readJson(res);

        if (data.success) {
            setSuccessMessage(checkinMsgEl, data.message || t('toast.rewardDeleted', {}, 'Reward deleted'));
            checkinMsgEl.className = 'text-success mt-2 mb-0';
            checkinEnabledEl.checked = false;
            updateCheckinDeleteBtn(null);
            showActionToast(data.message || t('toast.checkinDeleted', {}, 'Check-in reward deleted.'), 'success');
        } else {
            checkinMsgEl.textContent = data.message || t('toast.rewardDeleteFailed', {}, 'Failed to delete reward.');
            checkinMsgEl.className = 'text-danger mt-2 mb-0';
        }
    } catch (error) {
        console.error('Error deleting check-in reward:', error);
        checkinMsgEl.textContent = t('toast.networkError', {}, 'Network error. Try again.');
        checkinMsgEl.className = 'text-danger mt-2 mb-0';
    }
}
