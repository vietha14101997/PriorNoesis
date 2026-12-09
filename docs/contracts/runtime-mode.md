# Contract: Unified runtime, runtime mode and offline fallback (2.0.0-alpha.2)

## 1. Builds
- `priornoesis` (standard, network-capable): one executable for online and offline operation. Switching modes never replaces the executable, re-runs the installer, or touches host assets, Memory, Anchor or Graph state.
- `priornoesis-offline` (zero-network build, `--no-default-features --features tier1a-langs,tier1b-langs`): no network client is compiled in. `mode online` is refused (exit 14).

## 2. Configured mode, effective mode, fallback reason
- **Configured mode** is a persistent preference in `<config_dir>/runtime_mode.json` (`{"version":1,"mode":"online|offline"}`, private atomic write; `config_dir` is the existing config directory, by default `~/.config/jev`). The value `unset` means the file is absent (installations made before alpha.2); policy alone then decides, as before. A malformed file counts as offline (fail closed).
- **Effective mode** is what the current operation may use. It is online only if no restriction below applies.
- **Fallback reason** names the first applying restriction.

Deterministic precedence (first match wins; every step can only narrow):
1. compile-time capability (`zero_network_build`);
2. per-invocation `--offline` (`offline_flag`); `--no-jev` skips judgment for that command;
3. configured mode `offline` / invalid (`configured_offline`, `invalid_runtime_mode_file`);
4. machine outbound policy `policy.json` missing / invalid / `network_ceiling=offline`;
5. repository policy (evaluated per operation for the repository and data classes involved);
6. credential missing (`credential_missing`);
7. circuit breaker open for the provider/key/endpoint (`circuit_breaker_open`);
8. provider availability: reported `unknown`; it is learned only from a permitted operation.

`priornoesis mode online` never edits `policy.json`, so it cannot broaden outbound authorization. Online additionally requires a machine policy that allows it (`priornoesis policy set --default online`, an explicit user action). Every outbound request passes `policy::evaluate_outbound_policy_with_policy_file`, which enforces steps 2–5; steps 6–7 are enforced by the existing client.

`priornoesis mode status [--json]` is local. It reads the mode file, the policy, the credential status and the breaker row, and never contacts a provider. The JSON fields are `compiled_network_capability`, `configured_mode`, `effective_mode`, `fallback_reason`, `machine_policy`, `network_ceiling`, `repository_policy`, `credential_present`, `provider`, `circuit_breaker` and `provider_availability`.

## 3. Fallback
A provider failure never changes the configured mode. The existing bounded retries and circuit breaker apply, with no additional retries, background polling or health checks. Recovery happens on the next eligible operation once the breaker TTL has expired.

| Failure | Existing handling |
|---|---|
| Missing credential | `KEY_MISSING` (exit 2) for explicit judgment; native commands unaffected |
| Invalid / revoked / expired key (HTTP 401–403), exhausted credit (402, exhausted 429) | `KEY_UNAVAILABLE` (exit 10), breaker trips |
| Rate limited (429 after bounded retries) | `RATE_LIMITED` (exit 11) |
| Connection failure, timeout, 5xx | `TRANSIENT_ERROR` (exit 13) after bounded retries |
| Circuit breaker open | `KEY_UNAVAILABLE` (exit 10) without a request |
| Policy blocked / configured offline / `--offline` | `POLICY_BLOCKED` (exit 14) without a request |

## 4. Command capability matrix
| Command | Offline / fallback behavior |
|---|---|
| `prepare`, `hook`, `lint`, `doctor`, `mode`, `key`, `policy`, `install`/`uninstall`, `migrate` | Local only, in every mode |
| `locate`, `locate expand` | Native graph and deterministic ranking. Optional judgment rerank is skipped or falls back to the deterministic order, with the reason recorded in the result |
| `memory remember/recall/list/forget/prune/export/import/status/doctor` | Local. Semantic duplicate checks are skipped when judgment is unavailable, with no fabricated similarity |
| `memory distill` | Withholds candidates that need semantic selection when judgment is unavailable (existing behavior) |
| `anchor save/quick-save/show/status/clear/telemetry` | Local. Quality audits that require judgment are reported as not performed and never as passed |
| `decide`, `batch`, `verify` | Explicit remote judgment: they fail with the exit codes above; no local substitute result is produced |

No command converts missing remote evidence into a successful semantic verification.

## 5. Installer flavor transition
The default is unchanged: a scope whose manifest records the other flavor (`priornoesis-offline`/`jev-offline` vs `priornoesis`) is refused with `BINARY_IDENTITY_MISMATCH`. `priornoesis install … --adopt-offline-installation` (unified runtime only; exit 12 otherwise) explicitly allows the unified runtime to take over an offline-flavor record in that scope through the normal ownership checks: owned hooks, rules and skills are replaced without duplicates, user-modified assets are preserved, and the old binary file is left in place. If no runtime mode is configured yet, it writes `offline` first, so the adopted installation keeps its offline restriction until the user runs `priornoesis mode online` (and has a permitting policy). Reversal: run `priornoesis mode offline` (and remove `runtime_mode.json`) or reinstall the offline build with `uninstall` first. Project scopes are upgraded separately.

## 6. Credentials and onboarding
Keys are stored only through `priornoesis key set --stdin` (private `0600` file; never passed as arguments). The bootstrap asks for a key only on a fresh installation (no `policy.json`, `api_key` or `runtime_mode.json`), reads it from the terminal with echo disabled, and enables online only after an explicit second confirmation, which also writes `policy set --default online` because no policy exists yet. Skipping, or running without a terminal, writes `mode offline`. On upgrades and reinstalls, existing credentials, policy and mode are never changed.
