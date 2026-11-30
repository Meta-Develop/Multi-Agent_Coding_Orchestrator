# Project Inbox

Connect Orca 1.4.282 on Workbench, select a Git project, and choose **Refresh
Inbox**. The registered `workbench_inbox` production command rechecks project
registration and enumerates only that project's local worktrees. It reads
`reference list` and `agent list` using each canonical native worktree identity.
There are no provider writes, model launches, desktop activations, or polling.

Canonical stored GitHub issue/PR and Linear issue references remain **Link only**.
Native attachment and actor presence do not establish intake or an owning MACO
assignment. Titles, bodies, prompts, reference origins, session addresses and
connector metadata are excluded. Unknown hosts, credentials, URL queries/fragments,
mismatched numbers and malformed identifiers are refused. Missing or incomplete
per-worktree inventories show explicit unavailable counts, not complete zeros.
Known working/blocked/waiting/done actor counts are observations of native state.

## Remaining integration dependency

This checkout has the Sessions consumer but lacks its pinned producer,
`scripts/workbench-session.py` at producer
`9a556058642132cdcfdaa251a5dc1ccda42af26c`. The parent must supply the integrated
producer branch for the minimal service projection. The current Inbox explicitly
reports workflow/intake unavailable and disables **Prepare revision**. It does
not implement or claim a worker revision handoff.

The existing authoritative read-only source is
`maco inbox scan --github --permission github_read --json --repo <configured-repo>`.
Use the existing operator-configured authenticated route, immutable source binding,
and inbox/review lifecycle; do not introduce a connector credential store or issue
engine. In particular, `inbox resume-repair` is a later, grant-bound update of an
already admitted repair, not a generic worker-dispatch operation.

## Operator scenario to complete with the producer

1. Refresh the configured repository through the read-only inbox scan. Native
   links remain link only until actual intake proves a binding.
2. Select a verified failed check. Prepare a revision for the exact repository,
   issue, PR, check identity/SHA, logical/native owning run, and source assignment.
   Refuse stale heads, ambiguous ownership and protected branches.
3. Deduplicate that identity before using existing correction authority. Show
   prepared, submitted/unconfirmed, and acknowledged-worker states separately;
   transport success and actor presence do not establish delivery.
4. Inspect the revision through the existing candidate preview and evidence-only
   review. Exact candidate validation and existing publication authority remain
   necessary before applying/publishing. A reviewed revision is a separate state.

The parent owns real read-only public-CI replay after integration. No GitHub
comment, real Linear mutation, integration authorization, or model launch was
performed during this implementation.
