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
  assert.doesNotMatch(e.nodes.get('statusMessage').textContent, /stale/);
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
