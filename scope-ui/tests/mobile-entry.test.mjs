import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { test } from 'node:test';

const html = readFileSync(new URL('../../src/scope/placeholder.html', import.meta.url), 'utf8');
function node() {
  const listeners = new Map(), attrs = new Map();
  const n = { children: [], dataset: {}, style: {}, value: '', hidden: false, textContent: '',
    classList: { toggle() {} }, getContext: () => ({}),
    setAttribute: (k, v) => attrs.set(k, v), removeAttribute: k => attrs.delete(k),
    getAttribute: k => attrs.get(k),
    replaceChildren(...children) { this.children = children; },
    appendChild(child) { this.children.push(child); return child; },
    append(...children) { this.children.push(...children); },
    querySelectorAll: () => [], querySelector: () => node(),
    addEventListener(type, fn) { listeners.set(type, [...(listeners.get(type) || []), fn]); },
    dispatchEvent(event) { return Promise.all((listeners.get(event.type) || []).map(fn => fn(event))); },
  };
  return n;
}
async function entry(search = '', projects = [{id: 'repo / 日本', path: '/fixture/repo', runs: [{family:'o2', run:'durable & exact',event_count:1}]}], initialApi = {}) {
  const nodes = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(m => [m[1], node()]));
  const document = Object.assign(node(), { body: node(), getElementById: id => nodes.get(id), createElement: () => node() });
  const calls = [], streams = [];
  const location = {search, pathname:'/', hash:'#/live'};
  const window = {location, history:{replaceState: (_a,_b,url) => { window.lastUrl=url; }},
    matchMedia: () => ({matches:true}), requestAnimationFrame: () => 1, cancelAnimationFrame() {},
    addEventListener() {}, clearTimeout() {}, setTimeout() { throw Error('unexpected timer'); } };
  const api = {ok:true, status:200, body:{projects}, ...initialApi};
  const context = { document, window, URLSearchParams, console, CustomEvent: class {constructor(type, options) {this.type=type;this.detail=options.detail;}},
    fetch: async (url, options) => { calls.push({url, options}); return {ok:api.ok,status:api.status,json:async()=>api.body}; },
    EventSource: class {constructor(url) {this.url=url; streams.push(this);} close() {this.closed=true;}},
    localStorage: new Proxy({}, {get() {throw Error('unexpected persistence');}}),
    WebSocket: class {constructor() {throw Error('unexpected socket');}},
  };
  runInNewContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], context);
  await new Promise(resolve => setImmediate(resolve));
  return {nodes, window, api, calls, streams, document};
}

test('normal shipped Scope entry uses only the read-only API and preserves exact identity', async () => {
  const e = await entry('?repo=repo+%2F+%E6%97%A5%E6%9C%AC&family=o2&run=durable+%26+exact');
  assert.equal(e.document.body.dataset.macoPage, 'live');
  assert.deepEqual(e.calls.map(c=>c.url), ['/api/projects']);
  assert.equal(e.streams[0].url, '/api/stream?repo=repo+%2F+%E6%97%A5%E6%9C%AC&family=o2&run=durable+%26+exact');
  assert.equal(e.nodes.get('exactRunLink').hidden, false);
  assert.equal(e.nodes.get('exactRunLink').href, '?repo=repo+%2F+%E6%97%A5%E6%9C%AC&family=o2&run=durable+%26+exact#/live');
  assert.match(e.nodes.get('runLocation').textContent, /\/fixture\/repo/);
  const stream = e.streams[0]; stream.onopen();
  for (const status of ['running', 'blocked']) {
    stream.onmessage({lastEventId:status,data:JSON.stringify({repo:'repo / 日本',family:'o2',run:'durable & exact',node:'worker',role:'worker',kind:'status',ts:'2026-11-30T00:00:00Z',payload:{status}})});
    assert.ok(e.nodes.get('treeSummary').children.some(n=>n.dataset.status===status), JSON.stringify({status, nodes:e.nodes.get('treeSummary').children, error:e.nodes.get('errorMessage').textContent}));
  }
  stream.onerror();
  assert.equal(e.nodes.get('connection').dataset.state, 'error');
  assert.match(e.nodes.get('statusMessage').textContent, /stale/);
  stream.onopen();
  assert.equal(e.nodes.get('connection').dataset.state, 'live');
  assert.match(e.nodes.get('statusMessage').textContent, /Partial history.*stale.*Refresh runs/);
});

function emit(stream, status, id = '1', identity = {}) {
  stream.onmessage({lastEventId:id,data:JSON.stringify({repo:'repo / 日本',family:'o2',run:'durable & exact',node:'worker',role:'worker',kind:'status',ts:'2026-11-30T00:00:00Z',payload:{status},...identity})});
}
const statuses = e => e.nodes.get('treeSummary').children.filter(n=>n.dataset.status!=='group');

test('explicit refresh replaces process-local IDs, graph and replay cursor after restart', async () => {
  const e = await entry('?repo=repo+%2F+%E6%97%A5%E6%9C%AC&family=o2&run=durable+%26+exact');
  const old = e.streams[0]; old.onopen();
  emit(old, 'running');
  emit(old, 'blocked'); // An ID is still deduplicated within the same connection.
  assert.equal(statuses(e)[0].dataset.status, 'running');
  await e.nodes.get('replayButton').dispatchEvent({type:'click'});
  assert.equal(e.nodes.get('scrubber').value, '0');
  await e.nodes.get('refreshProjects').dispatchEvent({type:'click'});
  assert.equal(old.closed, true);
  assert.equal(statuses(e).length, 0);
  assert.match(e.nodes.get('statusMessage').textContent, /waiting for recorded events/);
  const fresh = e.streams.at(-1); fresh.onopen();
  assert.equal(fresh.url, old.url);
  emit(fresh, 'blocked'); // Restarted process reuses id 1 for new status.
  assert.equal(statuses(e)[0].dataset.status, 'blocked');
  assert.equal(e.nodes.get('scrubber').value, '1');
  assert.equal(e.nodes.get('scrubber').max, '1');
  assert.doesNotMatch(e.nodes.get('statusMessage').textContent, /Partial|stale/);
  old.onopen(); old.onerror(); emit(old, 'accepted', '2');
  assert.equal(statuses(e)[0].dataset.status, 'blocked');
  assert.equal(e.nodes.get('connection').dataset.state, 'live');
  // Discovery failure keeps the last recorded status visibly stale until recovery.
  e.api.ok = false;
  await e.nodes.get('refreshProjects').dispatchEvent({type:'click'});
  assert.equal(statuses(e)[0].dataset.status, 'blocked');
  assert.match(e.nodes.get('statusMessage').textContent, /stale/);
  e.api.ok = true;
  await e.nodes.get('refreshProjects').dispatchEvent({type:'click'});
  e.streams.at(-1).onopen(); emit(e.streams.at(-1), 'accepted');
  assert.equal(statuses(e)[0].dataset.status, 'accepted');
});

test('automatic reconnect accepts reused IDs and keeps live/archive partial-history feedback', async () => {
  for (const search of ['', '?mode=archive']) {
    const e = await entry(search), stream = e.streams[0]; stream.onopen();
    emit(stream, 'running'); stream.onerror();
    assert.equal(e.nodes.get('connection').dataset.state, 'error');
    assert.match(e.nodes.get('statusMessage').textContent, /stale.*Retrying/);
    stream.onopen();
    assert.match(e.nodes.get('statusMessage').textContent, /Partial history.*stale/);
    emit(stream, 'blocked');
    assert.equal(statuses(e)[0].dataset.status, 'blocked');
    assert.match(e.nodes.get('statusMessage').textContent, /Partial history.*stale/);
    assert.equal(e.nodes.get('connection').textContent, search ? 'ARCHIVE REPLAY' : 'LIVE STREAM');
    assert.equal(stream.url, search ? '/api/stream?since=0' : '/api/stream');
  }
});

test('every status row carries exact identity despite shared session and worker IDs in all projections', async () => {
  const e = await entry(), stream = e.streams[0]; stream.onopen();
  const identities = [
    {repo:'repo / 日本',family:'o2',run:'durable & exact'},
    {repo:'second <repo>',family:'o2',run:'durable & exact'},
    {repo:'repo / 日本',family:'consult',run:'durable & exact'},
    {repo:'repo / 日本',family:'o2',run:'another / run'},
  ];
  identities.forEach((identity, i) => {
    emit(stream, 'running', String(2*i+1), {...identity,node:'shared-session',role:'root'});
    emit(stream, i%2 ? 'blocked' : 'running', String(2*i+2), {...identity,parent:'shared-session'});
  });
  for (const view of ['session', 'repository', 'combined']) {
    e.nodes.get('viewSelect').value = view;
    await e.nodes.get('viewSelect').dispatchEvent({type:'change'});
    const rows = statuses(e);
    assert.equal(rows.length, identities.length*2);
    for (const identity of identities) {
      const label = `repository ${JSON.stringify(identity.repo)}, family ${JSON.stringify(identity.family)}, run ${JSON.stringify(identity.run)}`;
      assert.equal(rows.filter(row=>row.textContent.includes(label)).length, 2);
    }
  }
  assert.equal(e.nodes.get('exactRunLink').hidden, true);
  assert.equal(e.streams.length, 1);
});

test('stream history and ID cache stay bounded while replay and live edge remain usable', async () => {
  const e = await entry(), stream = e.streams[0]; stream.onopen();
  for (let i = 1; i <= 2000; i++) emit(stream, 'running', String(i));
  e.nodes.get('scrubber').value = '1';
  await e.nodes.get('scrubber').dispatchEvent({type:'input'});
  emit(stream, 'blocked', '2001');
  assert.equal(e.nodes.get('scrubber').max, '2000');
  assert.equal(e.nodes.get('scrubber').value, '0');
  assert.match(e.nodes.get('statusMessage').textContent, /Partial history/);
  await e.nodes.get('jumpToLive').dispatchEvent({type:'click'});
  assert.equal(statuses(e)[0].dataset.status, 'blocked');
  assert.equal(e.nodes.get('scrubber').value, '2000');
  emit(stream, 'accepted', '2001');
  assert.equal(statuses(e)[0].dataset.status, 'blocked');
  emit(stream, 'accepted', '1'); // The oldest cached ID was evicted with the bound.
  assert.equal(statuses(e)[0].dataset.status, 'accepted');
  assert.equal(e.nodes.get('scrubber').max, '2000');
});

test('exact link opens a fresh entry with the same project, family and run', async () => {
  const original = await entry('?repo=repo+%2F+%E6%97%A5%E6%9C%AC&family=o2&run=durable+%26+exact');
  const saved = new URL(original.nodes.get('exactRunLink').href, 'http://127.0.0.1/');
  const returned = await entry(saved.search);
  assert.notEqual(returned.streams[0], original.streams[0]);
  assert.equal(returned.calls.length, 1);
  assert.equal(returned.streams.length, 1);
  assert.equal(returned.streams[0].url, original.streams[0].url);
  for (const [id, value] of [['projectSelect', 'repo / 日本'], ['familySelect', 'o2'], ['runSelect', 'durable & exact']]) {
    assert.equal(returned.nodes.get(id).value, value);
  }
});

test('missing route stays selected, API failure closes stream and explicit refresh recovers', async () => {
  const e = await entry('?repo=missing&family=o2&run=gone');
  assert.equal(e.nodes.get('runSelect').value, 'gone');
  assert.match(e.nodes.get('routeStatus').textContent, /Selected run is unavailable/);
  assert.equal(e.nodes.get('exactRunLink').hidden, true);
  assert.equal(e.nodes.get('exactRunLink').getAttribute('href'), undefined);
  e.api.ok=false; e.api.status=503;
  await e.nodes.get('refreshProjects').dispatchEvent({type:'click'});
  assert.equal(e.streams[0].closed, true);
  assert.equal(e.nodes.get('connection').textContent, 'API ERROR');
  assert.match(e.nodes.get('routeStatus').textContent, /inventory unavailable/);
  e.api.ok=true; e.api.body={};
  await e.nodes.get('refreshProjects').dispatchEvent({type:'click'});
  assert.match(e.nodes.get('errorMessage').textContent, /invalid project inventory/);
  e.api.body={projects:[]};
  await e.nodes.get('refreshProjects').dispatchEvent({type:'click'});
  assert.equal(e.nodes.get('runSelect').value, 'gone');
  assert.equal(e.nodes.get('refreshProjects').disabled, false);
  assert.ok(e.calls.every(c=>c.url==='/api/projects' && !c.options.method));
});

test('initial unavailable access route does not connect a stream or expose an exact run action', async () => {
  const e = await entry('?repo=private&family=o2&run=exact', [], {ok:false,status:503});
  assert.equal(e.streams.length, 0);
  assert.equal(e.nodes.get('exactRunLink').hidden, true);
  assert.equal(e.nodes.get('runSelect').value, 'exact');
  assert.equal(e.nodes.get('connection').textContent, 'API ERROR');
  assert.match(e.nodes.get('routeStatus').textContent, /inventory unavailable/);
});
