# Project Inbox

Connect the pinned Orca runtime, select a registered Git project, and choose
**Refresh Inbox**. Stored GitHub/Linear references and native actor counts remain
observations. Attachment, a web link, and actor presence confer no intake,
assignment ownership, revision acceptance, review, or publication authority.
Incomplete native inventories have explicit unavailable counts.

## Failed CI to revision

Choose **Find CI service routes**, select an existing operator route, and click
**Refresh CI checks**. The native `workbench_inbox_workflow` command revalidates
that retained project registration and obtains its path from native custody.
The existing authenticated Sessions transport carries a typed `inbox_scan`
request. The service requires that path to equal its configured canonical Git
worktree root, or the exact `--inbox-project-root` configured by the operator,
and verifies origin, executable, config, filesystem and operator identity. Orca
currently registers Windows drive paths, while the service executes in Linux.
For that deployment the operator must explicitly map one registered root, for
example `--inbox-project-root 'C:/code/project' --repo /srv/project`. This binding
is pinned into the state domain and every observation; changing it invalidates
old state. There is no guessed Windows/WSL/SSH path mapping. A different project
or an absent mapping reports an explicit refusal.

The producer is now present: `scripts/workbench-session.py`. Its read-only
command is the existing:

```
maco inbox scan --github --permission github_read --repo <configured-root> --json
```

The scan must actually report `github_read`, success and no refusal. It is a
bounded view of the configured Inbox selection, not all repository history.
Fixed `/usr/bin/gh api --hostname github.com --method GET` requests supplement
its check summaries with repository identity, backend push permission, exact
open non-draft same-repository PR head, head-branch protection and numeric
check-run IDs. No response URL, check name, log, body, shell command or arbitrary
endpoint is followed or dispatched. Branch names are validated and encoded as
one API path component. Default/protected branches, absent protection evidence,
forks, incomplete check inventories, mismatched check SHAs, and heads changing
during the multi-read observation are refused. Completed `failure`, `timed_out`,
`action_required` and `startup_failure` check runs qualify; cancelled, pending,
skipped and successful checks do not.

Ownership requires exactly one service-owned immutable logical run/native
attempt/assignment whose authenticated finalized source report has the exact
PR head as its produced candidate. The existing direct Worker eligibility check
requires successful accepted Worker/parent/source reports, a publishable source,
known runtime and an exact candidate binding and assigned paths. Ambiguous,
missing, unsigned, unsupported or ineligible sources cannot request a revision.
The bounded owning-run query refuses inventories over 100 runs. Unknown source
queries fail closed. A source issue snapshot, when present, is retained by its
digest and must belong to this repository; a PR does not imply a guessed issue.

**Request revision** is a user action. Its retained observation hashes the full
service identity, repository ID, PR, head SHA, head branch, failed check IDs and
conclusions, source logical/native run, attempt, assignment, scope and candidate
binding. Before the first submission the service re-reads CI, permissions,
protection and source evidence, and holds the source operation lease through
admission. Changed evidence is refused. The finalized source is not a live
correction target: a fixed corrective goal enters the existing `Service.launch`
path (`supervise run --from-goal`) with normal admission, runtime selection and
review. The goal contains identity and validated scope only. This feature adds
no runtime selector, gate override, user-supplied command, alternate credential
store, or provider launcher. Existing live correction remains governed by its
Grok ACP evidence contract.

A deterministic request identity and the normal durable reservation deduplicate
lost replies, repeated clicks and different request IDs for the same goal.
Once reserved, replay reconciles that same service even if GitHub's head later
changes; it never launches replacement work. The UI shows **submitted,
acceptance unconfirmed**, actual service outcome, native attempt and MACO
lifecycle. A running/queued/exited service is not an accepted revision. Inspect
the returned run in Sessions for its candidate preview, exact validation and
existing evidence-only re-audit. Review and publication remain separate gates.
`inbox resume-repair` remains a grant-bound update of an already admitted repair;
this feature never calls it, merges, pushes, comments, or modifies a remote PR.

## Operator scenario

A registered `C:/code/project` has an explicit operator Inbox mapping to the
service's canonical `/srv/project`; its verified origin is `example/project`. An earlier accepted MACO Worker assignment produced head H
on `maco/fix`; PR #12 now points to H and check-run #321 failed. The operator
refreshes CI. The Inbox displays #12, H, #321 and the exact source run, native
attempt and assignment. Clicking **Request revision** revalidates that evidence
and submits a corrective task through ordinary admission. The operator sees the
new service run and acceptance remains unconfirmed. If the reply is lost,
**Reconcile revision request** observes the original run without another
submission. If someone pushes a new head before the first click, or changes
permission/protection, the service refuses and asks for a refreshed observation.
An unrelated workspace, copied link, missing source report or ambiguous head
owner cannot request work. After actual worker completion the operator opens
that run in Sessions, previews the candidate and uses normal validation/review.
Publication is a subsequent independently authorized operation.

## Validation boundary

Focused service fixtures simulate native authenticated reports and fixed GitHub
responses; they do not manufacture real cryptographic acceptance. Native tests
exercise typed requests, response projection, stale registration and workspace
boundaries. UI fixtures exercise click-only dispatch, refusal display, stale
selection and stable replay identity. No real read-only GitHub replay, remote
PR/account change, native subagent or provider launch is performed by these
tests. An operator replay requires an existing eligible authenticated source.

Verification in this checkout: ten focused service fixtures passed; the broader
service/issue/question/action regression passed 130 tests with three skips.
Protocol fixtures stub physical fsync (while retaining call and failure-injection
checks) to avoid slow sandbox flushes; these results do not establish crash
recovery under actual power loss. A standalone Rust harness compiled the actual
Workbench and session client modules and passed 62 tests using fixture route
custody. The Inbox/Workbench UI suite passed 24 tests, with TypeScript, focused
ESLint, Rust formatting and diff checks passing. The full desktop Cargo test
attempt stopped in environment prerequisites (C compiler/pkg-config/GTK lookup),
so the production desktop IPC harness was not executed here.
