import assert from 'node:assert/strict';
import { test } from 'node:test';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { pathToFileURL, fileURLToPath } from 'node:url';

const chromium = process.env.SCOPE_CHROMIUM;
// No install or network download. Run explicitly with the available local renderer.
test('shipped Scope entry renders live mobile runs, exact routes and failures', { skip: !chromium, timeout: 60000 }, async () => {
  assert.ok(existsSync(chromium), 'SCOPE_CHROMIUM must name an installed renderer');
  const profile = mkdtempSync(join(tmpdir(), 'scope-mobile-renderer-'));
  const browser = spawn(chromium, ['--headless', '--no-sandbox', '--no-zygote', '--disable-crash-reporter', '--disable-breakpad', '--disable-gpu', '--disable-dev-shm-usage',
    '--disable-background-networking', '--disable-component-update', '--disable-sync', '--disable-extensions',
    '--no-first-run', '--no-default-browser-check', '--metrics-recording-only', '--remote-debugging-pipe',
    '--host-resolver-rules=MAP * ~NOTFOUND', `--user-data-dir=${profile}`, 'about:blank'],
  { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'] });
  let seq = 0, buffer = '', browserErrors = '';
  browser.stderr.on('data', chunk => { browserErrors += chunk; });
  const pending = new Map();
  browser.stdio[3].on('error', () => {});
  browser.stdio[4].on('data', chunk => {
    buffer += chunk;
    let end;
    while ((end = buffer.indexOf('\0')) >= 0) {
      const line = buffer.slice(0, end); buffer = buffer.slice(end + 1);
      if (!line) continue;
      const reply = JSON.parse(line), item = pending.get(reply.id);
      if (item) { pending.delete(reply.id); clearTimeout(item.timer); reply.error ? item.reject(Error(reply.error.message)) : item.resolve(reply.result); }
    }
  });
  const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const id = ++seq;
    const timer = setTimeout(() => { pending.delete(id); reject(Error(`CDP timeout: ${method}: ${browserErrors}`)); }, 8000);
    pending.set(id, { resolve, reject, timer });
    browser.stdio[3].write(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }) + '\0');
  });
  try {
    const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
    const page = (method, params) => send(method, params, sessionId);
    const evaluate = async expression => {
      const result = await page('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
      assert.equal(result.exceptionDetails, undefined, JSON.stringify(result.exceptionDetails));
      return result.result.value;
    };
    const until = async expression => {
      for (let i = 0; i < 100; i++) {
        if (await evaluate(expression)) return;
        await new Promise(resolve => setTimeout(resolve, 25));
      }
      assert.fail(`UI did not settle: ${expression}`);
    };
    await page('Page.enable');
    await page('Page.addScriptToEvaluateOnNewDocument', { source: `
      window.calls=[]; window.streams=[]; window.apiFailure=false; window.invalidInventory=false;
      window.fetch=async(url,options)=>{ calls.push({url,options}); return {ok:!apiFailure,status:503,json:async()=>invalidInventory?{}:{projects:[
        {id:'repo / 日本',path:'/fixture/repo',runs:[{family:'o2',run:'durable & exact',event_count:2}]},
        {id:'second',path:'/fixture/second',runs:[{family:'consult',run:'durable & exact',event_count:1}]}]}} };
      window.EventSource=class {constructor(url){this.url=url;streams.push(this);queueMicrotask(()=>this.onopen?.());}close(){this.closed=true;}};
      window.emit=(status)=>streams.at(-1).onmessage({lastEventId:String(streams.length)+status,data:JSON.stringify({repo:'repo / 日本',family:'o2',run:'durable & exact',node:'worker-with-a-very-long-identifier-0123456789',role:'worker',kind:'status',ts:'2026-11-30T04:00:00Z',payload:{status}})};
    ` });
    const url = pathToFileURL(fileURLToPath(new URL('../../src/scope/placeholder.html', import.meta.url))).href;
    await page('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await page('Page.navigate', { url });
    await until('streams.length===1 && document.querySelector("#connection").dataset.state==="live"');
    assert.equal(await evaluate('document.body.dataset.macoPage'), 'live');
    assert.equal(await evaluate('streams[0].url'), '/api/stream');
    assert.equal(await evaluate('calls.length'), 1);
    assert.equal(await evaluate('document.querySelector("#exactRunLink").hidden'), true);
    for (const [id, value] of [['projectSelect', 'repo / 日本'], ['familySelect', 'o2'], ['runSelect', 'durable & exact']]) {
      await evaluate(`{const e=document.getElementById(${JSON.stringify(id)});e.value=${JSON.stringify(value)};e.dispatchEvent(new Event('change'));}`);
    }
    assert.equal(await evaluate('streams.slice(0,-1).every(s=>s.closed)'), true);
    assert.equal(await evaluate('streams.at(-1).url'), '/api/stream?repo=repo+%2F+%E6%97%A5%E6%9C%AC&family=o2&run=durable+%26+exact');
    await evaluate('emit("running")');
    await until('document.querySelector("#treeSummary").textContent.includes("running")');
    await evaluate('emit("blocked")');
    await until('document.querySelector("#treeSummary li[data-status=blocked]")');
    assert.match(await evaluate('document.querySelector("#selectionSummary").textContent'), /repo \/ 日本 · o2 · durable & exact/);
    const exact = await evaluate('document.querySelector("#exactRunLink").getAttribute("href")');
    assert.equal(exact, '?repo=repo+%2F+%E6%97%A5%E6%9C%AC&family=o2&run=durable+%26+exact#/live');
    for (const width of [320, 390, 560, 1280]) {
      await page('Emulation.setDeviceMetricsOverride', { width, height: 844, deviceScaleFactor: 1, mobile: true });
      await evaluate('new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))');
      assert.ok(await evaluate('document.documentElement.scrollWidth <= innerWidth'), `page overflow at ${width}px`);
      if (width <= 560) {
        assert.ok(await evaluate('document.querySelector("#treeSummary").getBoundingClientRect().height > 40'));
        assert.equal(await evaluate('getComputedStyle(document.querySelector("#treeCanvas")).display'), 'none');
        assert.ok(await evaluate('document.querySelector("#runSelect").getBoundingClientRect().height >= 44'));
      }
    }
    await evaluate('streams.at(-1).onerror()');
    assert.match(await evaluate('document.querySelector("#statusMessage").textContent'), /stale/);
    await evaluate('streams.at(-1).onopen()');
    assert.equal(await evaluate('document.querySelector("#connection").dataset.state'), 'live');
    // Exact return runs the complete shipped application again, preserving all three identities.
    await page('Page.navigate', { url: url + exact });
    await until('streams.length===1 && !document.querySelector("#exactRunLink").hidden');
    assert.match(await evaluate('streams[0].url'), /repo=.*&family=o2&run=durable/);
    // A route no longer watched must never silently observe another run.
    await page('Page.navigate', { url: url + '?repo=missing&family=o2&run=gone#/live' });
    await until('document.querySelector("#routeStatus").textContent.includes("Selected run is unavailable")');
    assert.equal(await evaluate('document.querySelector("#runSelect").value'), 'gone');
    assert.equal(await evaluate('document.querySelector("#exactRunLink").hasAttribute("href")'), false);
    await evaluate('apiFailure=true; document.querySelector("#refreshProjects").click()');
    await until('document.querySelector("#connection").textContent==="API ERROR"');
    assert.equal(await evaluate('streams.at(-1).closed'), true);
    assert.match(await evaluate('document.querySelector("#routeStatus").textContent'), /inventory unavailable/);
    await evaluate('apiFailure=false; invalidInventory=true; document.querySelector("#refreshProjects").click()');
    await until('document.querySelector("#errorMessage").textContent.includes("invalid project inventory")');
    await evaluate('invalidInventory=false; document.querySelector("#refreshProjects").click()');
    await until('document.querySelector("#connection").dataset.state==="live"');
    assert.equal(await evaluate('calls.every(c=>c.url==="/api/projects" && !c.options.method && c.options.cache==="no-store")'), true);
    // Other pages remain usable within the same normal entry on a phone.
    await page('Emulation.setDeviceMetricsOverride', { width: 320, height: 844, deviceScaleFactor: 1, mobile: true });
    for (const name of ['catalog', 'objective', 'live']) {
      await evaluate(`document.querySelector('[data-page="${name}"]').click()`);
      await until(`document.body.dataset.macoPage==="${name}"`);
      assert.ok(await evaluate('document.documentElement.scrollWidth <= innerWidth'), `${name} overflow`);
    }
  } finally {
    if (browser.exitCode === null && browser.signalCode === null) {
      await new Promise(resolve => { browser.once('exit', resolve); browser.kill(); });
    }
    for (const item of pending.values()) clearTimeout(item.timer);
    rmSync(profile, { recursive: true, force: true });
  }
});
