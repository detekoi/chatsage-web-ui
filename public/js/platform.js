// Which platform the signed-in channel is on, and what that platform can do.
//
// The server decides: GET /api/auth/status answers with `platform` and `capabilities` (see
// functions/src/utils/platform.ts). main.js hands that answer to setPlatformStatus() and then calls
// applyPlatformToPage(). Markup states what it needs, and this module follows it:
//
//   data-capability="ads"            hidden when the platform lacks that capability
//   data-platform-only="altstream"   shown only on that platform
//   data-i18n-altstream="page.x.y"   on an element with data-i18n: the text to use on AltStream
//
// Everything here uses the `hidden` attribute, never inline styles.

import { retranslate } from './i18n.js';

let status = { platform: 'twitch', capabilities: null };

export function setPlatformStatus(next) {
    const platform = next && next.platform === 'altstream' ? 'altstream' : 'twitch';
    const capabilities = next && next.capabilities && typeof next.capabilities === 'object' ? next.capabilities : null;
    status = { platform, capabilities };
}

export function getPlatform() {
    return status.platform;
}

export function isAltstream() {
    return status.platform === 'altstream';
}

/** True unless the server said the platform lacks it. Before the server answers, nothing is hidden. */
export function hasCapability(name) {
    return !status.capabilities || status.capabilities[name] !== false;
}

/** The name to show a person. A product name: never translated. */
export function platformName() {
    return isAltstream() ? 'AltStream' : 'Twitch';
}

export function applyPlatformToPage() {
    document.documentElement.dataset.platform = status.platform;

    document.querySelectorAll('[data-capability]').forEach(el => {
        el.hidden = !hasCapability(el.dataset.capability);
    });

    document.querySelectorAll('[data-platform-only]').forEach(el => {
        el.hidden = el.dataset.platformOnly !== status.platform;
    });

    document.querySelectorAll('[data-i18n-altstream]').forEach(el => {
        if (!isAltstream()) return;
        el.setAttribute('data-i18n', el.dataset.i18nAltstream);
        retranslate(el);
    });

    const tag = document.getElementById('platform-tag');
    if (tag) {
        tag.hidden = !isAltstream();
        if (isAltstream()) tag.textContent = platformName();
    }
}
