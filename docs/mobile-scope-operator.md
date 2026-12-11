# Everyday mobile observation and returning to a durable run

Scope is the real read-only client embedded in `mars scope serve`. Open its normal
root URL through an **already authenticated private access route** that you own.
The observer stays bound to loopback; a phone's `localhost` refers to the phone,
not the desktop. If you do not already have a suitable route, use your authenticated
desktop or the existing Orca companion. This change does not establish remote
access. Do not expose Scope publicly or change its Host checks, firewall,
Tailscale, or bind address to make this page work.

## On a phone with an existing route

1. Open your existing Scope URL. Live is the default page. The connection badge
   reports the stream connection, not whether a particular worker is running.
2. Choose **Project**, **Family**, then **Run**. The selection line shows the full
   identity; a bare run name can exist in multiple repositories and families.
   **Refresh runs** reads the current inventory after a new run is created or
   after access recovers. It preserves the selection and opens a fresh stream,
   replacing the browser's history and replay position. Use it after a server
   restart; stream event IDs are local to that server process.
3. At narrow widths, read the session status list and normalized event stream
   instead of panning a large canvas. Status comes from recorded normalized
   events, not inferred from an open connection. Every status row names its exact
   repository, family and run, even when different runs share session or worker
   IDs in the default Session view. History/replay controls affect
   only this browser's event cursor. Use **Jump to live** to return to its edge.
4. **Return to this exact run** is an ordinary Scope link carrying `repo`,
   `family`, and `run`. It opens that identity in Live. Bookmark it only in your
   own browser if desired; MARS does not persist it. The link contains run
   identity, never an Orca invitation. It neither launches a model nor resumes
   a process. Catalog's **Open live** uses the same filter contract.
5. If the identity is no longer discovered, Scope preserves the filters and says
   it is unavailable; it does not choose a replacement. If project discovery
   fails, restore your existing private route and press **Refresh runs**. During
   stream reconnects, previously displayed events may be stale. Automatic
   reconnects retain history and show a partial-history warning, including after
   new events arrive; **Refresh runs** reloads the available history. The browser
   retains at most 2,000 events and reports partial history when older events
   are dropped. A connected but quiet stream does not prove progress or success.

Scope has no pairing, terminal, authentication, or command execution API. It
cannot create an authenticated route, control Orca, open another device's desktop,
or map MARS run IDs to Orca/provider conversation IDs. Its relative API requests
stay on the origin you opened: `/api/projects` and `/api/stream`; the existing
per-run events endpoint remains unchanged.

## Return from an authenticated desktop or paired companion

On your already authenticated desktop, or in the official companion's existing
terminal on the same execution host, return to the exact repository and durable
MARS run. The selection displays the repository path **on the observer host**;
WSL paths are not Windows paths. For the `o2` family, check `mars --help` on
that host. If the command list includes top-level `status`, use this read-only
query:

```text
mars status '<exact-run-id>' --repo '<exact-repository-path>' --json
```

If the installed build exposes the legacy `supervise` group instead, use
`mars supervise status` with the same operands. Earlier builds can interpret
an unrecognized top-level command as an instruction.

Replace the placeholders with your own recorded identity and quote them for the
terminal's shell (the example uses POSIX/PowerShell single quotes; embedded quotes
need shell-specific escaping). The run ID is not an Orca session ID. Check the
reported run and state before taking any further action. `mars status`
reads the durable run; `mars resume` performs finalization and is **not** a
read-only substitute. No execution resume command is offered by Scope. Other run
families do not receive a guessed status/resume command; use their existing
first-party operator workflow or the exact Scope observation link.

## Official Orca pairing and reconnect path (pinned 1.4.282)

Keep device setup and its sole invitation/QR in the owning Orca screen. Use an
existing official user-facing companion/pairing screen when available. If that
screen is unavailable, an operator can explicitly type the first-party command
in an Orca-owned native terminal on the host running Orca:

```text
orca pair --mobile
```

The installed CLI says to scan with **Orca Mobile → Pair**, or use the offered
link inside Orca Mobile. Read the invitation only there. Do not paste it into
MARS, a Scope URL, logs, issue reports, clipboard helpers, or another MARS terminal
surface that captures output. For another desktop Orca (not a phone), the pinned
CLI documents **Settings → Remote Orca Servers → Add Server**; that is a separate
access-link workflow, not the phone's Pair screen.

This is an operator action with network consequences: the first network pairing
request can expand Orca's loopback-only listener to **every interface**. Fixed
bind addresses remain fixed. LAN/same tailnet access must already work; a fixed
loopback listener needs an existing forwarded address. `--address <host>` selects
an already reachable address; it does not create routing. Do not run pairing as
a connectivity probe. This work neither runs it automatically nor changes Scope's
listener. Do not add `--rotate`, `--grant-desktop-control`, `--relay`, or `--json`
to this workflow, and do not perform relay login or change network configuration.
The pinned contract says relay requires host sign-in and applies to mobile;
desktop-control grants apply to runtime access links, not phones.

For an **already paired** phone, reopen its existing Orca connection and select
the original host/workspace/terminal. Do not mint a fresh invitation merely to
reconnect. Existing paired clients keep access across unused-offer reuse and
rotation under Orca's own rules. If that connection or the official screen is
unavailable, stop at the existing desktop workflow; MARS cannot repair or replace
pairing. No owner phone was accessed in implementation verification. Windows and
second-client acceptance must be performed separately by the parent/operator.

## Which device runs what

| Component | Execution location | Authority |
| --- | --- | --- |
| MARS durable run and Scope observer | Existing desktop/WSL execution host | Existing run authority; Scope only reads artifacts |
| Scope HTML, phone list, filters and replay | Browser on the phone or desktop | Read-only existing Scope API; no shell |
| Orca runtime and `orca pair --mobile` | Existing Orca host, explicitly operated | Orca owns authentication and invitations |
| Installed `mobile-web` / `shared/mobile-bridge` | Official companion/browser client and host bridge | Orca's own paired access, separate from Scope |
| Manual `mars status` | Authenticated terminal on the MARS run's host | Read-only durable status; no model launch |

## Contract evidence and license

Verified by reading the installed `resources/app.asar` package, not by running
pairing: `package.json` pins `1.4.282`, `out/cli/specs/pair.js` specifies flags and
listener behavior, and `out/cli/server/pair.js` constructs the offer request and
rejects invalid relay/desktop-control combinations. The archive includes
`out/mobile-web/index.html` and
`out/shared/mobile-bridge/mobile-bridge-frame-bytes.js`. Those installed upstream
assets remain Orca's implementation; this Scope change does not vendor or execute
them. The archive's `LICENSE` is MIT, copyright (c) 2026 Lovecast Inc., and requires
the copyright and permission notice with copies or substantial portions. Its
notice is reproduced here for provenance:

```text
MIT License

Copyright (c) 2026 Lovecast Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
