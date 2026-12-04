import assert from 'node:assert/strict';
import { test } from 'node:test';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { Script } from 'node:vm';

const fixture = `
  window.calls=[]; window.streams=[]; window.apiFailure=false; window.invalidInventory=false;
  window.fetch=async(url,options)=>{
    if(url!=='/api/projects') throw Error('Unexpected fixture request: '+url);
    calls.push({url,options}); return {ok:!apiFailure,status:apiFailure?503:200,json:async()=>invalidInventory?{}:{projects:[
      {id:'repo / 日本',path:'/fixture/repo',runs:[{family:'o2',run:'durable & exact',event_count:2}]},
      {id:'second',path:'/fixture/second',runs:[{family:'o2',run:'durable & exact',event_count:1}]}]}};
  };
  window.EventSource=class {
    constructor(url){
      if(url!=='/api/stream' && !url.startsWith('/api/stream?')) throw Error('Unexpected fixture stream: '+url);
      this.url=url;this.sequence=0;streams.push(this);queueMicrotask(()=>this.onopen?.());
    }
    close(){this.closed=true;}
  };
  window.emit=(status,id=String(++streams.at(-1).sequence),identity={})=>streams.at(-1).onmessage({lastEventId:id,data:JSON.stringify({repo:'repo / 日本',family:'o2',run:'durable & exact',node:'worker-with-a-very-long-identifier-0123456789',role:'worker',kind:'status',ts:'2026-11-30T04:00:00Z',payload:{status},...identity})});
`;

// Parse the exact injected source even on machines without SCOPE_CHROMIUM.
test('renderer fixture JavaScript parses and emits a status event', async () => {
  const context = { queueMicrotask };
  context.window = context;
  new Script(fixture, { filename: 'mobile-renderer-fixture.js' }).runInNewContext(context);
  let event;
  const stream = new context.EventSource('/api/stream');
  stream.onmessage = message => { event = message; };
  context.emit('blocked');
  assert.equal(JSON.parse(event.data).payload.status, 'blocked');
  assert.equal(event.lastEventId, '1');
  context.emit('running', '1', {repo:'second',node:'shared-session',role:'root'});
  assert.equal(event.lastEventId, '1');
  assert.equal(JSON.parse(event.data).repo, 'second');
  assert.equal(JSON.parse(event.data).node, 'shared-session');
  assert.equal((await context.fetch('/api/projects', { cache: 'no-store' })).status, 200);
});

const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
async function within(promise, ms, message) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(Error(message)), ms);
    })]);
  } finally { clearTimeout(timer); }
}

const chromium = process.env.SCOPE_CHROMIUM;
// No install or network download. Run explicitly with the available local renderer.
test('shipped Scope entry renders live mobile runs, exact routes and failures', { skip: !chromium, timeout: 60000 }, async () => {
  assert.ok(existsSync(chromium), 'SCOPE_CHROMIUM must name an installed renderer');
  const profile = mkdtempSync(join(tmpdir(), 'scope-mobile-renderer-'));
  const browser = spawn(chromium, ['--headless', '--disable-crash-reporter', '--disable-breakpad', '--disable-gpu', '--disable-dev-shm-usage',
    '--disable-background-networking', '--disable-component-update', '--disable-sync', '--disable-extensions',
    '--no-first-run', '--no-default-browser-check', '--metrics-recording-only',
    '--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1',
    '--host-resolver-rules=MAP * ~NOTFOUND', `--user-data-dir=${profile}`, 'about:blank'],
  { stdio: ['ignore', 'ignore', 'pipe'] });
  let seq = 0, browserErrors = '', launchError, browserClosed = false, socket;
  browser.stderr.on('data', chunk => { browserErrors += chunk; });
  browser.on('error', error => { launchError = error; });
  const closed = new Promise(resolve => browser.once('close', () => { browserClosed = true; resolve(); }));
  const pending = new Map();
  const rejectPending = error => {
    for (const item of pending.values()) {
      clearTimeout(item.timer);
      item.reject(error);
    }
    pending.clear();
  };
  const send = (method, params = {}, sessionId, timeout = 8000) => new Promise((resolve, reject) => {
    if (socket?.readyState !== WebSocket.OPEN) return reject(Error('DevTools socket is not open'));
    const id = ++seq;
    const timer = setTimeout(() => { pending.delete(id); reject(Error(`CDP timeout: ${method}: ${browserErrors}`)); }, timeout);
    pending.set(id, { resolve, reject, timer });
    socket.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
  });
  try {
    // Chromium writes the ephemeral port and browser path in this owned profile.
    // Check its advertised address too; never connect to an owner browser or a remote endpoint.
    let endpoint;
    const deadline = Date.now() + 15000;
    while (!endpoint) {
      if (launchError) throw launchError;
      if (browserClosed) throw Error(`Chromium exited during startup: ${browserErrors}`);
      if (Date.now() >= deadline) throw Error(`Chromium startup timed out: ${browserErrors}`);
      const activePort = join(profile, 'DevToolsActivePort');
      const advertised = browserErrors.match(/DevTools listening on (ws:\/\/[^\s]+)/)?.[1];
      if (existsSync(activePort) && advertised) {
        const [port, path] = readFileSync(activePort, 'utf8').trim().split(/\r?\n/);
        assert.match(port, /^\d+$/);
        assert.ok(Number(port) > 0 && Number(port) <= 65535);
        assert.match(path, /^\/devtools\/browser\/[\w-]+$/);
        endpoint = `ws://127.0.0.1:${port}${path}`;
        assert.equal(advertised, endpoint, 'DevTools must advertise only the owned loopback endpoint');
      } else await delay(25);
    }
    socket = new WebSocket(endpoint);
    socket.addEventListener('message', ({ data }) => {
      const reply = JSON.parse(data), item = pending.get(reply.id);
      if (item) { pending.delete(reply.id); clearTimeout(item.timer); reply.error ? item.reject(Error(reply.error.message)) : item.resolve(reply.result); }
    });
    socket.addEventListener('close', () => rejectPending(Error('DevTools socket closed')));
    socket.addEventListener('error', () => rejectPending(Error('DevTools socket failed')));
    await within(new Promise((resolve, reject) => {
      socket.addEventListener('open', resolve, { once: true });
      socket.addEventListener('error', () => reject(Error('Cannot connect to owned Chromium')), { once: true });
    }), 8000, 'DevTools connection timed out');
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
    await page('Page.addScriptToEvaluateOnNewDocument', { source: fixture });
    const url = pathToFileURL(fileURLToPath(new URL('../../src/scope/placeholder.html', import.meta.url))).href;
    await page('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await page('Page.navigate', { url });
    await until('streams.length===1 && document.querySelector("#connection").dataset.state==="live"');
    assert.equal(await evaluate('document.body.dataset.macoPage'), 'live');
    assert.equal(await evaluate('streams[0].url'), '/api/stream');
    assert.equal(await evaluate('calls.length'), 1);
    assert.equal(await evaluate('document.querySelector("#exactRunLink").hidden'), true);
    // The default session projection can merge roots but every real status row
    // must still identify its exact run, including reused worker/session IDs.
    await evaluate(`
      emit('running','1',{node:'shared-session',role:'root'});
      emit('running','2',{parent:'shared-session'});
      emit('running','3',{repo:'second',node:'shared-session',role:'root'});
      emit('blocked','4',{repo:'second',parent:'shared-session'});
    `);
    const workers = await evaluate(`Array.from(document.querySelectorAll('#treeSummary li')).filter(e=>e.textContent.startsWith('worker-with-')).map(e=>({text:e.textContent,status:e.dataset.status}))`);
    assert.equal(workers.length, 2);
    assert.match(workers.find(row=>row.status==='running').text, /repository "repo \/ 日本", family "o2", run "durable & exact"/);
    assert.match(workers.find(row=>row.status==='blocked').text, /repository "second", family "o2", run "durable & exact"/);
    for (const width of [320, 390, 560]) {
      await page('Emulation.setDeviceMetricsOverride', { width, height: 844, deviceScaleFactor: 1, mobile: true });
      assert.ok(await evaluate('document.documentElement.scrollWidth <= innerWidth'), `multi-run page overflow at ${width}px`);
      assert.equal(await evaluate('getComputedStyle(document.querySelector("#treeSummary")).position'), 'static');
      assert.equal(await evaluate('document.querySelector("#treeSummary").getAttribute("aria-live")'), 'polite');
    }
    for (const [id, value] of [['projectSelect', 'repo / 日本'], ['familySelect', 'o2'], ['runSelect', 'durable & exact']]) {
      await evaluate(`{const e=document.getElementById(${JSON.stringify(id)});e.value=${JSON.stringify(value)};e.dispatchEvent(new Event('change'));}`);
    }
    assert.equal(await evaluate('streams.slice(0,-1).every(s=>s.closed)'), true);
    assert.equal(await evaluate('streams.at(-1).url'), '/api/stream?repo=repo+%2F+%E6%97%A5%E6%9C%AC&family=o2&run=durable+%26+exact');
    await evaluate('emit("running", "1")');
    await until('document.querySelector("#treeSummary").textContent.includes("running")');
    const oldStreamCount = await evaluate('streams.length');
    // Activate the ordinary Refresh runs button with the keyboard. The new
    // process starts at id 1 again and must replace both history and replay.
    await evaluate('document.querySelector("#replayButton").click(); document.querySelector("#refreshProjects").focus()');
    assert.equal(await evaluate('document.activeElement.id'), 'refreshProjects');
    await page('Input.dispatchKeyEvent', {type:'keyDown',key:'Enter',code:'Enter',windowsVirtualKeyCode:13,text:'\r',unmodifiedText:'\r'});
    await page('Input.dispatchKeyEvent', {type:'keyUp',key:'Enter',code:'Enter',windowsVirtualKeyCode:13});
    await until(`streams.length===${oldStreamCount+1} && document.querySelector("#connection").dataset.state==="live"`);
    assert.equal(await evaluate('document.querySelectorAll("#treeSummary li").length'), 0);
    await evaluate('emit("blocked", "1")');
    await until('document.querySelector("#treeSummary li[data-status=blocked]")');
    assert.equal(await evaluate('document.querySelector("#scrubber").max'), '1');
    assert.equal(await evaluate('document.querySelector("#scrubber").value'), '1');
    assert.doesNotMatch(await evaluate('document.querySelector("#statusMessage").textContent'), /Partial|stale/);
    await evaluate(`{const old=streams.at(-2);old.onopen();old.onerror();old.onmessage({lastEventId:'2',data:JSON.stringify({repo:'repo / 日本',family:'o2',run:'durable & exact',node:'worker-with-a-very-long-identifier-0123456789',role:'worker',kind:'status',payload:{status:'accepted'}})});}`);
    assert.equal(await evaluate('document.querySelectorAll("#treeSummary li[data-status=blocked]").length'), 1);
    assert.equal(await evaluate('document.querySelector("#connection").dataset.state'), 'live');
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
    assert.match(await evaluate('document.querySelector("#statusMessage").textContent'), /Partial history.*stale.*Refresh runs/);
    await evaluate('emit("accepted", "1")');
    await until('document.querySelector("#treeSummary li[data-status=accepted]")');
    assert.match(await evaluate('document.querySelector("#statusMessage").textContent'), /Partial history.*stale/);
    // Exact return runs the complete shipped application again, preserving all three identities.
    const exactUrl = new URL(exact, url).href;
    assert.equal(await evaluate('location.href'), exactUrl, 'selection already replaced the current URL');
    await evaluate('window.previousDocument = true');
    const { loaderId: blankLoader, errorText: blankError } = await page('Page.navigate', { url: 'about:blank' });
    assert.equal(blankError, undefined);
    assert.ok(blankLoader, 'about:blank must create a new document');
    await until('location.href==="about:blank" && document.readyState==="complete" && !window.previousDocument');
    const { loaderId: exactLoader, errorText: exactError } = await page('Page.navigate', { url: exactUrl });
    assert.equal(exactError, undefined);
    assert.ok(exactLoader, 'exact return must create a new document');
    assert.notEqual(exactLoader, blankLoader);
    await until('window.streams?.length===1 && document.querySelector("#exactRunLink")?.hidden===false');
    assert.equal(await evaluate('location.href'), exactUrl);
    assert.equal(await evaluate('window.previousDocument'), undefined);
    assert.equal(await evaluate('calls.length'), 1);
    assert.equal(await evaluate('streams[0].url'), '/api/stream?repo=repo+%2F+%E6%97%A5%E6%9C%AC&family=o2&run=durable+%26+exact');
    for (const [id, value] of [['projectSelect', 'repo / 日本'], ['familySelect', 'o2'], ['runSelect', 'durable & exact']]) {
      assert.equal(await evaluate(`document.getElementById(${JSON.stringify(id)}).value`), value);
    }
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
    try {
      if (socket?.readyState === WebSocket.OPEN) await send('Browser.close', {}, undefined, 2000).catch(() => {});
      socket?.close();
      if (!browserClosed && browser.pid) {
        try { await within(closed, 3000, 'Chromium did not shut down'); }
        catch {
          browser.kill('SIGKILL');
          await within(closed, 3000, 'Owned Chromium did not exit after termination');
        }
      }
    } finally {
      rejectPending(Error('Renderer test finished'));
      rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }
});
