# DeepSeek Flash public routing prior

The [version-1 snapshot](deepseek-public-2026-12-11.json) maps VulcanBench
Frontier v4 deterministic hidden behaviours to bounded `localized_code_change`.
The reference is `codex` / `gpt-6.1-sol` / `high` at 231/231, published
2026-10-01. For `deepseek` / `deepseek-flash`, the report published 2026-10-23
records 228/231 at `low`, 225/231 at `high`, and 226/231 at `max`. Using the
same reference gives 9870, 9740, and 9783 basis points respectively. Both
reports were read 2026-12-11. Under the 90-day window the reference is valid
through 2026-12-30 UTC. A new read retains the original publication date.
[Codex reference report](https://vulcanbench.com/benchmarks/swe-v4-gpt61-sol-v318.html) ·
[DeepSeek candidate report](https://vulcanbench.com/benchmarks/swe-v4-deepseek-flash-v327.html)

The DeepSeek sweep requested `deepseek-flash` through DSH `0.2.1-rc.2` in a
macOS sandbox. The report records the provider's mapping to V4.1-Flash-1017
during the sweep, and DeepSeek's API docs identify the same mapping as of
this read. The reports used different review panels, so the snapshot uses
only functional hidden-test counts on the same Frontier v4 suite. It omits
the combined score, judged code quality, and cost. These runs supply public
routing evidence for the API request identity. Installed harness, served
model, host confinement and local usage still need their own evidence.
[DeepSeek API model mapping](https://api-docs.deepseek.com/quick_start/pricing/) ·
[Frontier v4 methodology and column notes](https://vulcanbench.com/leaderboard.html)

`off`, other model IDs, and the Researcher task class `review_gate` are
unmapped. The public data supplies no execution capability policy or
qualification receipt. Load a single snapshot with this reference for
`localized_code_change`. The existing `public-localized-2026-11-04.json`
contains the same reference lane and task class, so merging both as separate
benchmark snapshots would be rejected. A combined snapshot would use one
reference row and retain each candidate row's original source dates.
