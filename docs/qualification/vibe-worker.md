# Vibe Worker qualification

Evidence reviewed 2026-12-11 for #879 and #1098. The CLI reference is Mistral
Vibe 3.2.1, released 2026-12-03. Its programmatic interface accepts a prompt
file, streams structured messages, and documents an `export.json` with
per-invocation usage even on infrastructure failure (exit 2).
[Release](https://github.com/mistralai/mistral-vibe/releases/tag/v3.2.1) ·
[Programmatic contract](https://github.com/mistralai/mistral-vibe/blob/v3.2.1/docs/programmatic-mode.md)

## Linux loopback capacity regression

`vibe_worker_loopback_http_429_retries_once_and_settles_reported_usage` runs a
direct terminal Worker through the supervisor assignment loop and the verified
external Vibe adapter. A small executable implements the Vibe wire contract
and connects only to the test's ephemeral IPv4 loopback stub. Each launch
receives a different prior usage export payload followed by an HTTP 429 with
`backend_out_of_capacity` and code `3505`. The executable derives the SDK
error envelope from the response and exits 2. The test supplies an isolated
synthetic credential through the real private staging and child environment
path.

The checks cover typed status and code, verified process cleanup, exact token
settlement before retry, one recorded 250 ms retry, and the terminal typed
failure after the second rejection. Both attempts' reported usage is retained
and unpriced token-only settlement keeps dispatch available. The executable
and HTTP responses are fixtures. Installed Vibe behavior and live Mistral
qualification require separate evidence. A missing or malformed usage export
still follows conservative settlement.

Run the ignored qualification test explicitly from an already configured Linux
systemd user manager with delegated cgroup v2 and the repository's pinned
toolchain. Use a private `TMPDIR` for test scratch. The case requires successful
execution through the verified sandbox to pass.

```sh
systemd-run --user --scope --quiet -p Delegate=yes --working-directory="$PWD" -- \
  cargo test --locked --lib vibe_worker_loopback_http_429_retries_once_and_settles_reported_usage -- --ignored
```

## Read-only Researcher contract

Vibe currently admits an execution-phase `Worker` with role category
`non_delegating_terminal_worker`, an empty nested assignment set, a managed
child worktree, and the `AssignmentChild` launch grant. The launch uses a
parent-held journal shell under the Linux writable sandbox. The static
capability row has unverified side-effect confinement and the external
runner rejects read-only Vibe. The supervisor Researcher admission and command
binding also exclude Vibe. The existing Vibe admission and external profile
tests cover those refusals.

A Researcher lane needs its own execution-phase `read_only_researcher`
admission, with no nested assignments, mechanical duty, licensed breakage,
or writable worktree exceptions. Its Linux profile must prove that workspace
and source inputs stay read-only, protect parent and control paths, and keep
provider access inside the approved runtime boundary. A restricted Vibe tool
list is useful inside that profile. Its programmatic `--trust` and
`--auto-approve` flags are approval controls, and the existing writable
journal shell is tied to Worker authority. [Tool configuration](https://docs.mistral.ai/vibe/code/cli/configuration)

The Researcher must return its own `ResearcherReport`, including read-only
and non-delegation attestations, zero observed diff, and inspection evidence
that the parent can verify under the Researcher evidence contract. The current
Vibe adapter extracts final assistant text and aggregates usage but has no
Researcher-specific proof for inspection actions. A future integration needs
the explicit capability and profile in `runtime_adapter/capabilities.rs` and
`external_agent.rs`, plan and launch admission in `supervise/researcher.rs`
and `supervise/assignment_execution.rs`, and parent verification of the
Researcher report. Negative coverage should prove refusal of writes, shell or
other unapproved tools, private-path reads, delegation, and forged inspection
evidence before any live Researcher run is accepted. The Vibe Researcher lane
remains refused pending that contract and its Linux verification.

## Public per-effort evidence

The [prior format](priors/README.md) requires a dated candidate for the exact
runtime/model/requested-effort combination plus a usable reference on the
same benchmark/version/metric and a justified task-class mapping. Mistral
publishes `deepseek-v4-1-flash-1017` and `zai-glm-5-3` as hosted model IDs. The
current Vibe adapter places only the model in its immutable argv and generated
model configuration. A requested effort in the supervisor record does not
configure the model call. [DeepSeek on Mistral](https://docs.mistral.ai/models/deepseek-v4-flash-1017) ·
[GLM on Mistral](https://docs.mistral.ai/vibe/code/cli/configuration#providers-and-models)

- VulcanBench Frontier v4 (published 2026-10-23) measured DeepSeek V4.1 Flash
  1017 at Low, High, and Max through DeepSeek Harness 0.2.1-rc.2 on DeepSeek's
  API. Those measurements bind that harness and provider. [Benchmark report](https://vulcanbench.com/benchmarks/swe-v4-deepseek-flash-v327.html)
- Terminal-Bench 4.1 lists DeepSeek V4.1 Flash 1017 at Max (2026-10-17 entry)
  and GLM-5.3 at Max (2026-08-14 entry) with Claude Code. The exact GLM and
  Flash model labels are distinct. [Publisher leaderboard](https://www.tbench.ai/?efforts=all&version=4.1)
- Z.ai reports GLM-5.3 Terminal-Bench 3.0 at Max with Claude Code 2.1.207.
  Its Terminal-Bench 2.1 footnote specifies the harness and sampling settings
  without an exact requested effort. [Z.ai model card](https://huggingface.co/zai-org/GLM-5.3#footnotes)

No Vibe public prior row is supported by the reviewed evidence. Import needs
a launch-bound effort for the exact Vibe/Mistral model and a dated evaluation
with a comparable eligible reference. Writable Worker and read-only
Researcher live evidence remain separate qualification gates.
