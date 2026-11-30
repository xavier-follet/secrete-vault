'use strict';
/**
 * Auto-lock and "pause auto-lock" in the real app (main + preload + renderer).
 * The idle limit is shortened to 2 s through SECRETE_AUTOLOCK_MS, so this takes ~20 s.
 *
 * Run: npx electron test/autolock.js --no-sandbox
 */
process.env.SECRETE_AUTOLOCK_MS = '2000';
const { app, BrowserWindow } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'secrete-autolock-'));
app.setPath('userData', tmp);
require('../src/main.js');

let failures = 0;
function check(label, cond, extra) {
  if (cond) console.log('  ✔ ' + label);
  else { failures++; console.error('  ✘ ' + label + (extra !== undefined ? ' -> ' + JSON.stringify(extra) : '')); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

app.whenReady().then(async () => {
  try {
    let win = null;
    for (let i = 0; i < 50 && !win; i++) { win = BrowserWindow.getAllWindows()[0] || null; if (!win) await sleep(200); }
    const ev = (code) => win.webContents.executeJavaScript(`(async () => { const $ = (s) => document.querySelector(s); ${code} })()`);
    for (let i = 0; i < 50; i++) { if (await ev('return !!window.api').catch(() => false)) break; await sleep(200); }

    const PW = 'autolock-test-password-1';
    const unlocked = () => ev('return (await api.status()).unlocked');
    const open = () => ev(`const r = await api.unlock({ password: ${JSON.stringify(PW)} }); state.unlocked = true; await enterVault(); return r.ok;`);

    await ev(`await api.setup({ password: ${JSON.stringify(PW)}, issuer: 't', account: 't' });`);
    check('unlocks', await open());

    // off by default: no button, and main refuses
    check('pause control hidden by default', await ev(`return $('#pause-box').classList.contains('hidden') && !$('#al-allow').checked`));
    check('main refuses to pause while the switch is off', (await ev(`return api.autolockPause({ minutes: 15 })`)).ok === false);

    // turn it on in Settings
    await ev(`$('#btn-security').click(); await new Promise((r) => setTimeout(r, 200)); $('#al-allow').click();`);
    await sleep(300);
    check('switch shows the pause button', await ev(`return !$('#pause-box').classList.contains('hidden') && !$('#pause-idle').classList.contains('hidden')`));
    check('switch is saved to settings.json', JSON.parse(fs.readFileSync(path.join(tmp, 'settings.json'), 'utf8')).allowPause === true);

    // limits are enforced in main, not in the renderer
    for (const m of [0, -5, 481, 99999, 'abc']) {
      check(`rejects ${JSON.stringify(m)} minutes`, (await ev(`return api.autolockPause({ minutes: ${JSON.stringify(m)} })`)).ok === false);
    }

    // a pause keeps the vault open past the idle limit, and the UI says so
    await ev(`$('#pause-open').click(); document.querySelector('#pause-choices [data-min="15"]').click();`);
    await sleep(300);
    check('pause band shows time left', await ev(`return !$('#pause-active').classList.contains('hidden') && /left$/.test($('#pause-left').textContent)`));
    await sleep(4500); // > 2 s idle limit + check interval
    check('still unlocked past the idle limit', await unlocked());

    // ending it early brings auto-lock back, counted from that moment
    await ev(`$('#pause-end').click();`);
    await sleep(300);
    check('band is gone after End pause', await ev(`return $('#pause-active').classList.contains('hidden') && !$('#pause-idle').classList.contains('hidden')`));
    check('not locked right after ending', await unlocked());
    await sleep(4000);
    check('auto-lock works again after ending the pause', !(await unlocked()));

    // a pause that runs out hands control back to auto-lock
    await open();
    check('main accepts a short pause', (await ev(`return api.autolockPause({ minutes: 0.03 })`)).ok === true); // 1.8 s
    await sleep(3000);
    check('pause ended by itself', (await ev(`return api.autolockState()`)).pausedUntil === 0);
    check('band is gone after it ran out', await ev(`return $('#pause-active').classList.contains('hidden')`));
    await sleep(3500);
    check('auto-lock resumed after it ran out', !(await unlocked()));

    // locking by hand ends a pause; it does not survive an unlock
    await open();
    await ev(`await api.autolockPause({ minutes: 15 }); await api.lock();`);
    await open();
    check('manual lock cleared the pause', (await ev(`return api.autolockState()`)).pausedUntil === 0);
    check('band is gone after unlocking again', await ev(`return $('#pause-active').classList.contains('hidden')`));

    // turning the switch off ends a running pause and hides the button
    await ev(`await api.autolockPause({ minutes: 15 }); $('#btn-security').click(); await new Promise((r) => setTimeout(r, 200)); $('#al-allow').click();`);
    await sleep(300);
    const st = await ev(`return api.autolockState()`);
    check('switching off ends the pause', st.pausedUntil === 0 && st.allowPause === false);
    check('pause button hidden again', await ev(`return $('#pause-box').classList.contains('hidden')`));
    check('settings.json updated', JSON.parse(fs.readFileSync(path.join(tmp, 'settings.json'), 'utf8')).allowPause === false);

    // regression: a real click on the switch must not scroll the whole page (the hidden checkbox once did)
    await ev(`for (let i = 0; i < 14; i++) await api.saveSecret({ secret: { title: 'Item ' + i, type: 'login', username: 'u' + i, password: 'p' } });
      await refreshSecrets(); // shows the empty pane, so open Settings again
      $('#btn-security').click(); await new Promise((r) => setTimeout(r, 200));
      $('#autolock-block').scrollIntoView({ block: 'center' });`);
    await sleep(300);
    const pt = await ev(`const b = $('#al-allow').parentElement.querySelector('.track').getBoundingClientRect(); return { x: Math.round(b.x + b.width / 2), y: Math.round(b.y + b.height / 2) }`);
    win.webContents.focus();
    for (const type of ['mouseMove', 'mouseDown', 'mouseUp']) { win.webContents.sendInputEvent({ type, x: pt.x, y: pt.y, button: 'left', clickCount: 1 }); await sleep(80); }
    await sleep(800);
    check('clicking the switch turns it on', await ev(`return $('#al-allow').checked`));
    check('clicking the switch does not scroll the page', await ev(`return document.documentElement.scrollTop === 0 && document.body.scrollTop === 0 && $('#view-vault').getBoundingClientRect().top === 0`));
  } catch (e) {
    failures++;
    console.error(e);
  } finally {
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
    console.log(failures === 0 ? 'AUTOLOCK OK' : `AUTOLOCK FAILED (${failures})`);
    app.exit(failures === 0 ? 0 : 1);
  }
});
