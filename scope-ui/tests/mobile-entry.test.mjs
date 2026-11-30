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
  // Inspect retention bounds without adding a production debug API. Every
  // regression fixture still enters through the shipped EventSource handler.
  // Normalize only this in-memory test input for Windows Git checkouts.
  let fixtureHooks = 0;
  const script = html.match(/<script>([\s\S]*?)<\/script>/)[1].replace(/\r\n/g, '\n').replace(
    /^        discover\(\);\n      \}\)\(\);$/gm,
    () => {
      fixtureHooks++;
      return `        window.fixture = {state, buildGraph, batch(callback) {
          const savedRender = render;
          render = function () {};
          try { callback(); } finally { render = savedRender; render(); }
        }};
        discover();
      })();`;
    },
  );
  assert.equal(fixtureHooks, 1, 'expected exactly one retention fixture hook before script execution');
  runInNewContext(script, context);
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

// Normalized event fixtures use identical node IDs in distinct namespaces.
const checkpointRuns = [
  {repo:'repo / 日本', family:'o2', run:'durable & exact'},
  {repo:'second <repo>', family:'o2', run:'durable & exact'},
  {repo:'repo / 日本', family:'consult', run:'durable & exact'},
  {repo:'repo / 日本', family:'o2', run:'another / run'},
];
function recordedEvent(sequence, identity, node, role, status, extra = {}) {
  return { ...identity, node, role, kind:'status',
    ts: new Date(Date.UTC(2026, 10, 30, 0, 0, sequence)).toISOString(),
    payload:{status}, ...extra };
}
function sendRecorded(stream, event, id) {
  stream.onmessage({lastEventId:String(id), data:JSON.stringify(event)});
}
function runRows(e, identity) {
  const label = `repository ${JSON.stringify(identity.repo)}, family ${JSON.stringify(identity.family)}, run ${JSON.stringify(identity.run)}`;
  return statuses(e).filter(row => row.textContent.includes(label));
}
function subjectRow(e, identity, label) {
  const row = runRows(e, identity).find(row => row.textContent.startsWith(label + ','));
  assert.ok(row, `missing ${label} in ${JSON.stringify(identity)}`);
  return row;
}
async function scrubTo(e, value) {
  e.nodes.get('scrubber').value = String(value);
  await e.nodes.get('scrubber').dispatchEvent({type:'input'});
}
function graphFacts(graph) {
  return JSON.stringify({
    nodes: Array.from(graph.nodes.values()).sort((a,b)=>a.id.localeCompare(b.id)),
    edges: graph.edges.slice().sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b))),
  });
}
function checkpointFixture(count = 4008) {
  const events = [];
  checkpointRuns.forEach((identity, i) => {
    const status = ['running', 'blocked', 'accepted', 'done'][i];
    events.push(recordedEvent(events.length + 1, identity, 'shared-root', 'root', status));
    events.push(recordedEvent(events.length + 1, identity, 'shared-worker', 'worker', status, {parent:'shared-root'}));
  });
  const a = checkpointRuns[0];
  events.push(recordedEvent(9, a, 'shared-worker', 'worker', undefined,
    {kind:'gate', parent:'shared-root', payload:{validation:{name:'fixture check', success:false}}}));
  events.push(recordedEvent(10, a, 'auditor', 'auditor', 'accepted',
    {parent:'shared-root', payload:{status:'accepted', covers:['shared-worker']}}));
  events.push(recordedEvent(11, a, 'peer', 'supervisor', undefined,
    {kind:'escalate', parent:'shared-root', payload:{origin:'shared-worker'}}));
  // Anonymous validation IDs depend on the original event position.
  events.push(recordedEvent(12, a, 'shared-worker', 'worker', undefined,
    {kind:'gate', parent:'shared-root', payload:{validation:{success:true}}}));
  for (let number = 13; number <= count; number++) {
    const status = number === 2009 ? 'blocked' : number >= 3000 ? 'accepted' : undefined;
    events.push(recordedEvent(number, a, 'shared-worker', 'worker', status, {parent:'shared-root'}));
  }
  return events;
}

test('2001+ recorded events preserve quiet roots and exact run state across eviction, replay, restart and refresh', async () => {
  const e = await entry(), stream = e.streams[0]; stream.onopen();
  const events = checkpointFixture();
  // Render at the boundary assertions while ingesting every normalized record
  // through the real handler; no intermediate DOM redraw is needed for the fixture.
  e.window.fixture.batch(() => {
    events.slice(0, 2000).forEach((event, index) => sendRecorded(stream, event, index + 1));
  });
  await scrubTo(e, 1);
  sendRecorded(stream, events[2000], 2001);
  assert.equal(e.nodes.get('scrubber').value, '0');
  assert.equal(subjectRow(e, checkpointRuns[0], 'root · shared-root').dataset.status, 'running');
  assert.equal(statuses(e).length, 1, 'cursor zero is the state after the evicted event, before the first retained event');
  assert.match(e.nodes.get('clock').textContent, /2026-11-30T00:00:01.000Z.*checkpoint before retained window/);
  assert.match(e.nodes.get('runSummary').textContent, /Partial history.*Replay limited.*cursor 0/);
  assert.equal(e.nodes.get('runSummary').dataset.partial, 'true');
  await e.nodes.get('jumpToLive').dispatchEvent({type:'click'});
  assert.equal(subjectRow(e, checkpointRuns[0], 'root · shared-root').dataset.status, 'running');
  assert.equal(subjectRow(e, checkpointRuns[1], 'root · shared-root').dataset.status, 'blocked');
  e.window.fixture.batch(() => {
    events.slice(2001).forEach((event, index) => sendRecorded(stream, event, index + 2002));
  });
  assert.equal(e.nodes.get('scrubber').max, '2000');
  assert.equal(e.nodes.get('scrubber').value, '2000');
  assert.equal(subjectRow(e, checkpointRuns[0], 'shared-worker').dataset.status, 'accepted');
  for (const view of ['session', 'repository', 'combined']) {
    e.nodes.get('viewSelect').value = view;
    await e.nodes.get('viewSelect').dispatchEvent({type:'change'});
    for (const [i, identity] of checkpointRuns.entries()) {
      assert.equal(subjectRow(e, identity, 'root · shared-root').dataset.status, ['running','blocked','accepted','done'][i]);
      if (i) assert.equal(subjectRow(e, identity, 'shared-worker').dataset.status, ['running','blocked','accepted','done'][i]);
    }
    assert.equal(subjectRow(e, checkpointRuns[0], 'gate · fixture check').dataset.status, 'blocked');
    assert.ok(e.nodes.get('edgeSummary').children.some(row => /coverage/.test(row.textContent)));
    assert.ok(e.nodes.get('edgeSummary').children.some(row => /origin/.test(row.textContent)));
    await e.nodes.get('replayButton').dispatchEvent({type:'click'});
    assert.equal(subjectRow(e, checkpointRuns[0], 'shared-worker').dataset.status, 'running');
    assert.equal(subjectRow(e, checkpointRuns[1], 'shared-worker').dataset.status, 'blocked');
    await scrubTo(e, 1);
    assert.equal(subjectRow(e, checkpointRuns[0], 'shared-worker').dataset.status, 'blocked');
    await e.nodes.get('jumpToLive').dispatchEvent({type:'click'});
    assert.equal(subjectRow(e, checkpointRuns[0], 'shared-worker').dataset.status, 'accepted');
  }
  // Compare the checkpoint reduction with a full-history reduction, including
  // gate identity, hierarchy, coverage and escalation, in every projection.
  const {state, buildGraph} = e.window.fixture;
  for (const view of ['session','repository','combined']) {
    state.view = view;
    const checkpoint = state.graphCheckpoint, offset = state.evictedEvents;
    const bounded = graphFacts(buildGraph(state.events));
    state.graphCheckpoint = null; state.evictedEvents = 0;
    const complete = graphFacts(buildGraph(events));
    state.graphCheckpoint = checkpoint; state.evictedEvents = offset;
    assert.equal(bounded, complete, `checkpoint must preserve graph facts in ${view} view`);
  }
  assert.equal(state.evictedEvents, 2008);
  assert.equal(state.events.length, 2000);
  assert.equal(state.eventIds.size, 2000);
  assert.ok(state.eventKeys.size <= 2000);
  assert.equal(state.graphCheckpoint.runContexts.size, 4);
  assert.ok(state.graphCheckpoint.nodes.size < 20);
  assert.equal(state.graphCheckpoint.explicitCoverage.length, 1);
  assert.doesNotMatch(e.nodes.get('statusMessage').textContent, /Graph state incomplete/);
  // Automatic reconnect retains checkpoint facts but accepts reused process IDs.
  stream.onerror(); stream.onopen();
  sendRecorded(stream, recordedEvent(5000, checkpointRuns[1], 'shared-worker', 'worker', 'running', {parent:'shared-root'}), '1');
  assert.equal(subjectRow(e, checkpointRuns[1], 'shared-worker').dataset.status, 'running');
  assert.equal(subjectRow(e, checkpointRuns[0], 'shared-worker').dataset.status, 'accepted');
  assert.match(e.nodes.get('statusMessage').textContent, /Partial history.*Refresh runs/);
  await e.nodes.get('refreshProjects').dispatchEvent({type:'click'});
  assert.equal(stream.closed, true);
  assert.equal(state.graphCheckpoint, null);
  assert.equal(state.evictedEvents, 0);
  assert.equal(state.lostNodeStates, 0);
  assert.equal(state.lostCoverageEdges, 0);
  assert.equal(statuses(e).length, 0);
  assert.equal(e.nodes.get('scrubber').value, '0');
  const fresh = e.streams.at(-1); fresh.onopen();
  sendRecorded(fresh, recordedEvent(5001, checkpointRuns[0], 'shared-root', 'root', 'blocked'), '1');
  assert.equal(statuses(e).length, 1);
  assert.equal(subjectRow(e, checkpointRuns[0], 'root · shared-root').dataset.status, 'blocked');
  assert.equal(e.nodes.get('scrubber').max, '1');
  assert.doesNotMatch(e.nodes.get('statusMessage').textContent, /Partial|checkpoint|incomplete/);
  assert.equal(e.nodes.get('runSummary').dataset.partial, 'false');
  sendRecorded(stream, events[0], '2');
  assert.equal(subjectRow(e, checkpointRuns[0], 'root · shared-root').dataset.status, 'blocked');
  assert.equal(e.nodes.get('errorMessage').textContent, '');
});

test('2003 events retain both explicit roots in one run for cross-run parents and replay', async () => {
  const e = await entry(), stream = e.streams[0]; stream.onopen();
  const source = checkpointRuns[0], child = checkpointRuns[1];
  const events = [
    recordedEvent(1, source, 'first-root', 'root', 'running'),
    recordedEvent(2, source, 'second-root', 'root', 'blocked'),
  ];
  for (let heartbeat = 1; heartbeat <= 2000; heartbeat++) {
    const status = heartbeat === 1 ? 'running' : heartbeat < 1000 ? 'blocked' : 'accepted';
    events.push(recordedEvent(events.length + 1, source, 'first-root', 'root', status,
      {payload:{heartbeat:true, status, private_detail:'fixture-private-payload'}}));
  }
  events.push(recordedEvent(2003, child, 'cross-run-worker', 'worker', 'running', {parent:'second-root'}));
  e.window.fixture.batch(() => {
    events.forEach((event, index) => sendRecorded(stream, event, index + 1));
  });
  const {state, buildGraph} = e.window.fixture;
  const checkpoint = state.graphCheckpoint, offset = state.evictedEvents;
  assert.equal(events.length, 2003);
  assert.equal(offset, 3);
  assert.equal(state.events.length, 2000);
  assert.equal(state.eventIds.size, 2000);
  assert.equal(state.eventKeys.size, 2000);
  assert.equal(checkpoint.nodes.size, 2);
  assert.equal(checkpoint.runContexts.size, 1);
  assert.equal(checkpoint.explicitCoverage.length, 0);
  assert.deepEqual(Array.from(checkpoint.nodes.values(), node => [node.rawId, node.rootSubject]),
    [['first-root', true], ['second-root', true]]);
  assert.equal(state.lostNodeStates, 0);
  assert.equal(state.lostCoverageEdges, 0);
  const retainedFacts = JSON.stringify({nodes:[...checkpoint.nodes], runs:[...checkpoint.runContexts]});
  assert.doesNotMatch(retainedFacts, /private_detail|fixture-private-payload|"payload"/);

  for (const view of ['session', 'repository', 'combined']) {
    e.nodes.get('viewSelect').value = view;
    await e.nodes.get('viewSelect').dispatchEvent({type:'change'});
    await e.nodes.get('replayButton').dispatchEvent({type:'click'});
    for (const cursor of [0, 1, 1999, 2000]) {
      await scrubTo(e, cursor);
      assert.equal(subjectRow(e, source, 'root · first-root').dataset.status,
        cursor === 0 ? 'running' : cursor === 1 ? 'blocked' : 'accepted');
      assert.equal(subjectRow(e, source, 'root · second-root').dataset.status, 'blocked');
      assert.equal(runRows(e, child).filter(row => row.textContent.startsWith('cross-run-worker,')).length,
        cursor === 2000 ? 1 : 0);
      const bounded = graphFacts(buildGraph(state.events.slice(0, state.cursor)));
      state.graphCheckpoint = null; state.evictedEvents = 0;
      let complete;
      try { complete = graphFacts(buildGraph(events.slice(0, offset + state.cursor))); }
      finally { state.graphCheckpoint = checkpoint; state.evictedEvents = offset; }
      assert.equal(bounded, complete, `${view} cursor ${cursor} must match full history`);
      if (view === 'session' && cursor === 2000) {
        const graph = buildGraph(state.events);
        const worker = [...graph.nodes.values()].find(node => node.rawId === 'cross-run-worker');
        assert.equal(worker.groupKey, 'session:second-root');
        assert.equal(graph.nodes.get(worker.parent).label, 'Session · second-root');
      }
    }
    await e.nodes.get('jumpToLive').dispatchEvent({type:'click'});
    assert.equal(subjectRow(e, source, 'root · first-root').dataset.status, 'accepted');
    assert.match(e.nodes.get('statusMessage').textContent, /Partial history.*Replay limited/);
    assert.doesNotMatch(e.nodes.get('statusMessage').textContent, /Graph state incomplete/);
  }
  assert.equal(JSON.stringify({nodes:[...checkpoint.nodes], runs:[...checkpoint.runContexts]}), retainedFacts,
    'replay and projections must not mutate the retained checkpoint facts');
  assert.equal(e.nodes.get('errorMessage').textContent, '');
});

test('status and gate root declarations survive representation changes, eviction and cross-run replay', async () => {
  const e = await entry(), stream = e.streams[0]; stream.onopen();
  const source = checkpointRuns[0], cases = [];
  for (const declaration of ['status', 'gate', 'nested']) {
    for (const other of ['status', 'gate', 'nested']) {
      cases.push({node:`root-${declaration}-then-${other}`, steps:[[declaration, 'root'], [other, 'worker']]});
      cases.push({node:`${other}-then-root-${declaration}`, steps:[[other, 'worker'], [declaration, 'root']]});
    }
  }
  // All other event kinds use ensureSubject, including an existing gate subject.
  for (const kind of ['spawn', 'claim', 'accept', 'reject', 'escalate']) {
    cases.push({node:`gate-then-root-${kind}`, steps:[['gate', 'worker'], [kind, 'root']]});
  }
  const events = [recordedEvent(1, source, 'selected-root', 'root', 'running')];
  for (const {node, steps} of cases) {
    for (const [kind, role] of steps) {
      const detail = {name:'check', status:'blocked', private_detail:'fixture-private-gate-payload'};
      events.push(recordedEvent(events.length + 1, source, node, role, undefined,
        {kind:kind === 'nested' ? 'gate' : kind, payload:kind === 'nested' ? {validation:detail} : detail}));
    }
  }
  events.push(recordedEvent(events.length + 1, source, 'ordinary-gate', 'worker', undefined,
    {kind:'gate', payload:{status:'blocked'}}));
  const offset = events.length;
  // Only the checkpoint can supply root membership when the children arrive.
  for (let cursor = 1; cursor <= 2000 - cases.length - 1; cursor++) {
    events.push(recordedEvent(events.length + 1, source, 'selected-root', 'worker',
      cursor === 1 ? 'blocked' : 'accepted'));
  }
  for (const {node} of [...cases, {node:'ordinary-gate'}]) {
    events.push(recordedEvent(events.length + 1, {...checkpointRuns[1], run:`child-${node}`},
      `child-${node}`, 'worker', 'running', {parent:node}));
  }
  e.window.fixture.batch(() => {
    events.forEach((event, index) => sendRecorded(stream, event, index + 1));
  });
  const {state, buildGraph} = e.window.fixture, checkpoint = state.graphCheckpoint;
  assert.equal(state.evictedEvents, offset);
  assert.equal(state.events.length, 2000);
  assert.equal(state.eventIds.size, 2000);
  assert.equal(state.eventKeys.size, 2000);
  assert.equal(checkpoint.runContexts.size, 1);
  assert.equal(state.lostNodeStates, 0);
  assert.equal(state.lostCoverageEdges, 0);
  for (const {node} of cases) {
    const subject = [...checkpoint.nodes.values()].find(fact => fact.rawId === node);
    assert.ok(subject, `raw identity must survive for ${node}`);
    assert.equal(subject.rootSubject, true, `root evidence must survive for ${node}`);
  }
  assert.equal([...checkpoint.nodes.values()].find(fact => fact.rawId === 'ordinary-gate').rootSubject, false);
  const retainedFacts = JSON.stringify({nodes:[...checkpoint.nodes], runs:[...checkpoint.runContexts], coverage:checkpoint.explicitCoverage});
  assert.doesNotMatch(retainedFacts, /private_detail|fixture-private-gate-payload|"payload"/);
  for (const view of ['session', 'repository', 'combined']) {
    e.nodes.get('viewSelect').value = view;
    await e.nodes.get('viewSelect').dispatchEvent({type:'change'});
    await e.nodes.get('replayButton').dispatchEvent({type:'click'});
    for (const cursor of [0, 1, 1999, 2000]) {
      await scrubTo(e, cursor);
      const graph = buildGraph(state.events.slice(0, cursor));
      state.graphCheckpoint = null; state.evictedEvents = 0;
      let complete;
      try { complete = graphFacts(buildGraph(events.slice(0, offset + cursor))); }
      finally { state.graphCheckpoint = checkpoint; state.evictedEvents = offset; }
      assert.equal(graphFacts(graph), complete, `${view} cursor ${cursor} must match full history`);
      assert.equal(subjectRow(e, source, 'root · selected-root').dataset.status,
        cursor === 0 ? 'running' : cursor === 1 ? 'blocked' : 'accepted');
      if (view === 'session' && cursor === 2000) {
        for (const {node} of cases) {
          const child = [...graph.nodes.values()].find(fact => fact.rawId === `child-${node}`);
          assert.equal(child.groupKey, `session:${node}`);
          assert.equal(graph.nodes.get(child.parent).label, `Session · ${node}`);
        }
        const ordinary = [...graph.nodes.values()].find(fact => fact.rawId === 'child-ordinary-gate');
        assert.notEqual(ordinary.groupKey, 'session:ordinary-gate', 'ordinary gates must not imply explicit roots');
      }
    }
    await e.nodes.get('jumpToLive').dispatchEvent({type:'click'});
    assert.match(e.nodes.get('statusMessage').textContent, /Partial history.*Replay limited/);
    assert.doesNotMatch(e.nodes.get('statusMessage').textContent, /Graph state incomplete/);
  }
  assert.equal(JSON.stringify({nodes:[...checkpoint.nodes], runs:[...checkpoint.runContexts], coverage:checkpoint.explicitCoverage}), retainedFacts);
  assert.equal(e.nodes.get('errorMessage').textContent, '');
});

test('checkpoint cardinality stays bounded and explicitly reports real graph loss', async () => {
  const e = await entry('?view=combined'), stream = e.streams[0]; stream.onopen();
  const {state, buildGraph} = e.window.fixture;
  const lostRun = {...checkpointRuns[0], run:'run-1'}, childRun = checkpointRuns[1];
  const events = [recordedEvent(1, lostRun, 'lost-gate-root', 'root', undefined,
    {kind:'gate', payload:{name:'lost check', status:'blocked', private_detail:'fixture-private-cap-payload'}})];
  for (let number = 2; number <= 4000; number++) {
    events.push(recordedEvent(number, {...checkpointRuns[0], run:`run-${number}`}, 'shared-root', 'root', 'blocked'));
  }
  events.push(recordedEvent(4001, childRun, 'late-child', 'worker', 'running', {parent:'lost-gate-root'}));
  // Distinct runs test the context bound as well as the node bound. No services,
  // persistence, timers or browser accounts are involved in these fixtures.
  // Batch drawing only for the cardinality stress test; ingestion, eviction,
  // checkpointing and user feedback still run for every actual stream message.
  e.window.fixture.batch(() => {
    events.forEach((event, index) => sendRecorded(stream, event, index + 1));
  });
  assert.equal(state.events.length, 2000);
  assert.equal(state.eventIds.size, 2000);
  assert.equal(state.eventKeys.size, 2000);
  assert.equal(state.graphCheckpoint.nodes.size, 2000);
  assert.equal(state.graphCheckpoint.runContexts.size, 2000);
  assert.equal(state.lostNodeStates, 1);
  assert.match(e.nodes.get('statusMessage').textContent, /Graph state incomplete.*2000 nodes.*discarded 1 node states/);
  assert.match(e.nodes.get('runSummary').textContent, /Graph state incomplete/);
  await e.nodes.get('replayButton').dispatchEvent({type:'click'});
  assert.equal(statuses(e).length, 2000);
  assert.equal(runRows(e, {...checkpointRuns[0], run:'run-1'}).length, 0);
  assert.equal(subjectRow(e, {...checkpointRuns[0], run:'run-2'}, 'root · shared-root').dataset.status, 'blocked');
  assert.match(e.nodes.get('runSummary').textContent, /Graph state incomplete/);
  const checkpoint = state.graphCheckpoint, offset = state.evictedEvents;
  assert.doesNotMatch(JSON.stringify({nodes:[...checkpoint.nodes], runs:[...checkpoint.runContexts]}),
    /lost-gate-root|private_detail|fixture-private-cap-payload|"payload"/);
  for (const view of ['session', 'repository', 'combined']) {
    state.view = view;
    for (const cursor of [0, 2000]) {
      const bounded = buildGraph(state.events.slice(0, cursor));
      state.graphCheckpoint = null; state.evictedEvents = 0;
      let complete, afterCap;
      try {
        complete = buildGraph(events.slice(0, offset + cursor));
        state.evictedEvents = 1;
        afterCap = buildGraph(events.slice(1, offset + cursor));
      }
      finally { state.graphCheckpoint = checkpoint; state.evictedEvents = offset; }
      assert.notEqual(graphFacts(bounded), graphFacts(complete), `${view} cursor ${cursor} deliberately loses capped root facts`);
      assert.equal(graphFacts(bounded), graphFacts(afterCap), `${view} cursor ${cursor} loses only the capped root`);
      assert.equal([...bounded.nodes.values()].some(node => node.rawId === 'lost-gate-root'), false);
      assert.equal([...complete.nodes.values()].find(node => node.rawId === 'lost-gate-root').rootSubject, true);
      if (view === 'session' && cursor === 2000) {
        const child = graph => [...graph.nodes.values()].find(node => node.rawId === 'late-child');
        assert.equal(child(complete).groupKey, 'session:lost-gate-root');
        assert.notEqual(child(bounded).groupKey, 'session:lost-gate-root', 'root membership shares the node cap');
      }
    }
  }
  await e.nodes.get('refreshProjects').dispatchEvent({type:'click'});
  assert.equal(state.graphCheckpoint, null);
  assert.equal(state.lostNodeStates, 0);
  assert.doesNotMatch(e.nodes.get('runSummary').textContent, /incomplete/);
});

test('checkpoint deduplicates coverage and reports loss at its independent edge limit', async () => {
  const e = await entry(), stream = e.streams[0]; stream.onopen();
  e.window.fixture.batch(() => {
    for (let number = 1; number <= 2010; number++) {
      const event = number <= 10 ?
        recordedEvent(number, checkpointRuns[0], 'auditor', 'auditor', 'accepted',
          {payload:{status:'accepted', covers:number === 1 ? Array.from({length:4001}, (_,i)=>`target-${i}`) : ['target-1']}}) :
        recordedEvent(number, checkpointRuns[0], 'worker', 'worker', 'running');
      sendRecorded(stream, event, number);
    }
  });
  const state = e.window.fixture.state;
  assert.equal(state.graphCheckpoint.nodes.size, 1);
  assert.equal(state.graphCheckpoint.runContexts.size, 1);
  assert.equal(state.graphCheckpoint.explicitCoverage.length, 4000);
  assert.equal(state.lostNodeStates, 0);
  assert.equal(state.lostCoverageEdges, 1);
  assert.match(e.nodes.get('statusMessage').textContent, /Graph state incomplete.*4000 coverage edges.*discarded 0 node states and 1 coverage edges/);
  assert.equal(e.nodes.get('errorMessage').textContent, '');
});

test('eviction retains no-ID deduplication until the last identical SSE record leaves the window', async () => {
  const e = await entry(), stream = e.streams[0]; stream.onopen();
  const duplicate = recordedEvent(0, checkpointRuns[0], 'worker', 'worker', 'blocked');
  const state = e.window.fixture.state;
  e.window.fixture.batch(() => {
    sendRecorded(stream, duplicate, '1');
    sendRecorded(stream, duplicate, '2');
    for (let number = 3; number <= 2001; number++) {
      sendRecorded(stream, recordedEvent(number, checkpointRuns[0], 'worker', 'worker', 'running'), number);
    }
  });
  assert.equal(state.evictedEvents, 1);
  sendRecorded(stream, duplicate, '');
  assert.equal(state.evictedEvents, 1, 'the identical record with ID 2 is still retained');
  assert.equal(subjectRow(e, checkpointRuns[0], 'worker').dataset.status, 'running');
  sendRecorded(stream, recordedEvent(2002, checkpointRuns[0], 'worker', 'worker', 'running'), '2002');
  assert.equal(state.evictedEvents, 2);
  sendRecorded(stream, duplicate, '');
  assert.equal(state.evictedEvents, 3, 'both original copies are now outside the window');
  assert.equal(subjectRow(e, checkpointRuns[0], 'worker').dataset.status, 'blocked');
  assert.equal(state.events.length, 2000);
  assert.ok(state.eventKeys.size <= 2000);
});
