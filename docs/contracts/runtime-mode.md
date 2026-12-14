# Contract: Unified runtime, runtime mode and offline fallback (2.0.0-alpha.2)

## 1. Builds
- `priornoesis` (standard, network-capable): one executable for online and offline operation. Switching modes never replaces the executable, re-runs the installer, or touches host assets, Memory, Anchor or Graph state. Release artifacts (from 2.0.0-alpha.3) are built with the default features plus `tier2-langs`, so all eleven language extractors, including Kotlin and Swift, are included.
- `priornoesis-offline` (zero-network build; release artifacts from 2.0.0-alpha.3 use `--no-default-features --features tier1a-langs,tier1b-langs,tier2-langs`): no network client is compiled in. `mode online` is refused (exit 14).
- The crate's developer default features are unchanged (`online`, `tier1a-langs`, `tier1b-langs`); `tier2-langs` is selected explicitly for release builds.

## 2. Configured mode, effective mode, fallback reason
- **Configured mode** is a persistent preference in `<config_dir>/runtime_mode.json` (`{"version":1,"mode":"online|offline"}`, private atomic write; `config_dir` is the existing config directory, by default `~/.config/jev`). The value `unset` means the file is absent (installations made before alpha.2); policy alone then decides, as before. A malformed file counts as offline (fail closed).
- **Effective mode** is what the current operation may use. It is online only if no restriction below applies.
- **Fallback reason** names the first applying restriction.

Deterministic precedence (first match wins; every step can only narrow):
1. compile-time capability (`zero_network_build`);
2. per-invocation `--offline` (`offline_flag`); `--no-jev` skips judgment for that command;
3. runtime-mode restriction: an `offline` or malformed `runtime_mode.json` in the resolved config directory (`configured_offline`, `invalid_runtime_mode_file`) or beside a relocated effective policy file (`policy_adjacent_runtime_offline`, `invalid_runtime_mode_file`);
4. machine outbound policy `policy.json` missing / invalid / `network_ceiling=offline`;
5. repository policy (evaluated per operation for the repository and data classes involved);
6. credential missing (`credential_missing`);
7. circuit breaker open for the provider/key/endpoint (`circuit_breaker_open`);
8. provider availability: reported `unknown`; it is learned only from a permitted operation.

`priornoesis mode online` never edits `policy.json`, so it cannot broaden outbound authorization. Online additionally requires a machine policy that allows it (`priornoesis policy set --default online`, an explicit user action). Outbound authority is layered:
- **Machine-level authority** (`policy::evaluate_machine_outbound_policy`) applies to every provider request. It covers steps 2–4: `--offline`, the shared runtime-mode restriction, and machine policy.
- **Repository-aware semantic authorization** (`evaluate_outbound_policy_with_policy_file`) applies to requests that send repository-derived data: `decide`, `batch`, Locate rerank, and the Memory and Anchor semantic steps. It adds step 5, repository policy and data classes, on top of the machine level.
- **Provider credential verification** (`verify`) sends no repository data and is governed by machine-level authority only.
- **Software distribution** (`update`) is a separate authority (§7). It never uses provider credentials or the data policy, and it is forbidden only by `--offline` and the zero-network build. The **automatic update notice** is eligible only when there is no runtime-mode restriction (shared resolver) and the machine policy ceiling is not offline. Beyond those checks it uses no provider credentials or data policy.

Credentials (step 6) are loaded only after the applicable authority permits the request. For explicit judgment (`decide`, `batch`), the local credential is **required** after authorization and before any response-cache reuse. An authorized request without its credential therefore reports `KEY_MISSING` even when a cached answer exists, and that cached answer is kept. A local credential means the key file is present; it does not confirm the provider is available. Response-cache reuse comes next, and a cache hit sends no request. On a cache miss, the circuit breaker (step 7) is checked before transport. Optional judgment consumers (Locate rerank, Memory, Anchor) keep deferred credential loading and their native fallback.

`priornoesis mode status [--json]` is local. Its `circuit_breaker` field uses exactly the judgment client's breaker identity: the resolved key file (whose signature changes on key rotation), the provider, and the provider base URL from the client's own resolver (`--base-url` > `PRIORNOESIS_BASE_URL`/`JEV_BASE_URL` > provider default). It does not use the full decision endpoint. An applicable open breaker is reported as `effective_mode: offline`, `fallback_reason: circuit_breaker_open`, while the configured mode is unchanged. It reads the mode file, the policy, the credential status and the breaker row, and never contacts a provider. The JSON fields are `compiled_network_capability`, `configured_mode`, `effective_mode`, `fallback_reason`, `machine_policy`, `network_ceiling`, `repository_policy`, `credential_present`, `provider`, `circuit_breaker` and `provider_availability`. `runtime_restriction` names the applicable restriction (mode, directory, `policy_adjacent`). Outbound policy evaluation, `mode status` and the automatic update notice all use one resolver, `policy::resolve_runtime_mode`. `configured_mode` is always the preference in the resolved config directory; a policy-adjacent restriction affects only `effective_mode` and `fallback_reason`, and no file is rewritten.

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
The default is unchanged: a scope whose manifest records the other flavor (`priornoesis-offline`/`jev-offline` vs `priornoesis`) is refused with `BINARY_IDENTITY_MISMATCH`.

`priornoesis install … --adopt-offline-installation` (unified runtime only; exit 12 otherwise) lets the unified runtime take over an offline-flavor record in that scope through the normal ownership checks:
- owned hooks, rules and skills are replaced without duplicates;
- user-modified assets are preserved;
- the old binary file is left in place.

After successful preflight and **before** applying (never during `--dry-run` or after a failed preflight), it records the runtime mode `offline`, even if an online preference existed. If that write fails, nothing is installed (`RUNTIME_MODE_WRITE_FAILED`, exit 12). If the later apply fails, the offline restriction is kept, not rolled back, and is reported. The JSON field `runtime_mode` reports the previous value. Online then requires an explicit `priornoesis mode online`. The bootstrap exposes the same path (see docs/install.md).

To reverse, uninstall and reinstall the offline build. Project scopes are upgraded separately.

## 6. Credentials, onboarding and the offline default
The native installer records `offline` after any successful install whose configuration is fresh (no `policy.json`, `api_key` or `runtime_mode.json`). It reports this as `runtime_mode: {action: set_offline, reason: fresh_installation_default}`. In every other case it leaves the configured mode, credentials and policy untouched (`action: preserved`). This holds for every entry point (bootstrap, archive, `update`).

The runtime-mode gate reads the preference from the resolved config directory and from the directory of the effective policy file. A relocated `PRIORNOESIS_POLICY_FILE`/`JEV_POLICY_FILE` therefore cannot bypass it, and conflicting `PRIORNOESIS_*`/`JEV_*` config roots are refused (exit 12).

Keys are stored only through `priornoesis key set --stdin` (private `0600` file; never passed as an argument). The bootstrap asks for a key only on a fresh installation, reads it with echo disabled, and enables online only after a second explicit confirmation, which also writes `policy set --default online`.

## 7. Package lifecycle
- **`update`:** `priornoesis update [--check | --dry-run] [--yes] [--version V] [--json]`, unified runtime only.
  - Release metadata comes from the official GitHub releases list, which includes prereleases; the "latest stable" endpoint is not used.
  - Eligible releases have a non-draft `v<semver>` tag that carries both `priornoesis-<v>-macos-arm64.tar.gz` and `SHA256SUMS.txt`, and are strictly newer by semver precedence. Downgrades and equal versions are refused.
  - The archive is downloaded into a private (0700) temporary directory and verified before anything runs: checksum, then the exact archive layout (no links or special files), then the executable checksum, then Mach-O arm64, then `--version`.
  - The new binary's native installer runs a dry-run first and then the real install, and the result is verified. Downloaded scripts are never executed.
  - Applying needs a terminal confirmation or `--yes`. Without a terminal and without `--yes` it exits 12 (`UPDATE_AUTHORIZATION_REQUIRED`) and changes nothing.
  - A verification failure before apply changes nothing. A failed apply reports `installation_changed: unknown` and leaves the native installer's backups in place; no extra rollback is claimed.
  - Only the global scope is updated; project scopes are updated with `install --project`.
  - Runtime mode, policy and credentials are preserved.
- **Update networking:** an explicit `update` / `update --check` needs no API key and does not consult or change the outbound data policy. `--offline` and the zero-network build forbid it (exit 14). The zero-network build is updated manually from the release archive.
- **Explicit update and the notice cache:** `update`, `update --check` and `update --dry-run` never write the notice cache. `--version V` for an unpublished or ineligible version reports `VERSION_UNAVAILABLE` (exit 12), not up-to-date.
- **Update notice:** opt-in with `priornoesis update --notify on|off`, stored in `<config_dir>/update_check.json`.
  - Release metadata is fetched at most once per 24 hours; otherwise the cached observation is used.
  - The notice is shown on stderr only, only after successful non-JSON, non-dry-run `install`/`uninstall` on a terminal; also suppressed when the machine policy ceiling is offline.
  - It is never shown in configured-offline mode, with `--offline`, in the zero-network build, or with `PRIORNOESIS_NO_UPDATE_NOTICE=1`.
  - Lookup failures are silent and never fail the command.
  - No repository, request, session, credential, Memory or Anchor data is sent.
- **Uninstall:** `uninstall --global|--project DIR` is unchanged. `uninstall --global --remove-bin` also removes the executable only when all of the following hold:
  - the global manifest records it as installer-copied, of this flavor, with unchanged bytes;
  - no other install manifest is bound to it;
  - no preserved (user-modified) managed skill, workflow, rule block or hook references it, by absolute path or as the bare command name;
  - the install-manifest directory, every other manifest and every preserved asset can be read (anything unreadable or malformed withholds removal).

  Otherwise removal is withheld and the reasons are reported (`binary_removal`). An executable kept by an earlier plain uninstall and reused by a later reinstall is not re-owned on the basis of identical bytes; `--remove-bin` then withholds removal (`binary_not_copied_by_installer`) and the file can be deleted manually. Arbitrary external scripts that call the binary cannot be detected. Memory, Anchor, caches, policy, credentials, backups and legacy binaries are never removed, and there is no purge-all operation.

## 8. Provider outbound authority (enforcement boundary)
Provider transport is reached only through `JevClient` in `priornoesis-client`: `request_json` (used only by `verify`) and the decision dispatch in `decide_internal`. Every production entry point evaluates outbound authority before any provider request:

| Entry point | Outbound operation | Authorization | Enforcement location | Credential load | Retry / recovery | Restricted behavior | Evidence |
|---|---|---|---|---|---|---|---|
| `priornoesis verify` → `JevClient::verify` | GET provider verify URL | machine-level: `--offline`, runtime-mode restriction (shared resolver), machine policy (missing/invalid/ceiling offline). No repository data is sent, so repository policy does not apply | `policy::evaluate_machine_outbound_policy` in `verify()`; the CLI runs the same check before eagerly constructing the client | after the authority check | bounded transport retries; on success clears the breaker; trips it on disabled or exhausted key | `POLICY_BLOCKED`, exit 14, no transport, no key load, no breaker change | `ur_p4_verify_honors_machine_outbound_authority_before_transport` |
| `priornoesis decide` | POST decisions | machine-level + repository policy + data classes (`evaluate_outbound_policy_with_policy_file`) | CLI machine-level pre-check, then the deferred-key client (`JevClient::new_lazy` + `with_required_credential`) evaluates the repository-aware policy in `decide_internal`, then requires the credential, then looks up the cache | after machine **and** repository policy, before cache reuse | bounded retries; breaker check before transport | exit 14, zero requests; an authorized request without a key reports `KEY_MISSING` (exit 2) | `ur_offline_restrictions_…`, `ur_p3_…`, `ur_p4_decide_and_batch_…`, `ur_p5_repository_policy_precedes_credentials_…` |
| `priornoesis batch` | POST decisions per row | as decide | CLI machine-level pre-check (applies to all rows equally), then each row's repository-aware policy in the deferred-key client | per row, after machine and repository policy, before cache reuse | as decide; rows ordered, `--fail-on-error` unchanged | a `POLICY_BLOCKED` (or `KEY_UNAVAILABLE`) row aborts the batch with exit 14 and a non-row error report (existing abort semantics); `KEY_MISSING` and other errors are per-row records; zero requests | `ur_p4_decide_and_batch_…`, `ur_p5_…` (both) |
| `locate` optional rerank (`--no-jev` skips) | POST decisions (metadata-only payload) | machine-level authority + repository policy + verified repository identity + data class `locate_candidate_metadata_only`, all against the **resolved effective machine policy file** (`PRIORNOESIS_POLICY_FILE`/`JEV_POLICY_FILE` honored; no reconstructed default path) | the Locate adapter (`judge.rs` `evaluate_policy`) and the client both receive the same resolved `policy_file` | lazy (`new_lazy`) | existing Locate dispatch budget and sealed dispatch | deterministic native result with fallback status, zero requests | `ur_native_capabilities_…`, `ur_p7_locate_judgment_uses_effective_policy_file`, Locate suites |
| Memory semantic checks / `memory distill` | POST decisions | as decide | client `decide` | client constructed `.ok()`; absent client means native path | as decide | semantic step withheld, never fabricated | Memory suites, `ur_native_capabilities_…` |
| Anchor quality audit | POST decisions | as decide | client `decide` | as Memory | as decide | audit reported as not performed | Anchor suites |
| `prepare`, `hook`, `mode status`, `lint` | none | — | no provider client | — | — | local only | `ur_mode_status_…`, prepare/hook suites |

Breaker recovery is not a separate request: it happens only as a side effect of a permitted `verify` or decision, so it can never override `--offline`, a runtime-mode restriction or a machine/repository restriction. Software distribution (`update`, update notice) is a separate authority (§7) and never uses provider credentials.

### Explicit judgment precedence (decide / batch)
| Condition | Cold cache | Warm cache |
|---|---|---|
| machine or runtime restriction | `POLICY_BLOCKED` (14), no key load, 0 requests | same; cache not consulted |
| repository or data-class restriction | `POLICY_BLOCKED` (14), no key load, 0 requests | same; cache not consulted |
| authorized, credential missing | `KEY_MISSING` (2), 0 requests | `KEY_MISSING` (2), 0 requests; cached answer kept |
| authorized, credential present | breaker check, then provider request | cached answer, 0 requests |

Before P5 the eager client failed with `KEY_MISSING` at construction. P5's deferred client could return a cached answer when `--provider` was explicit; P6 restores the `KEY_MISSING` contract without changing cache keys, schema, TTL or scope binding.

Telemetry note: Locate's `backend_call_count` counts logical backend invocations, including one refused by policy before transport. Actual HTTP attempts are reported separately by the client metrics (`http_attempts_executed`), and zero-request claims in tests come from the local provider's own observations.

Effective policy path: every consumer obtains the machine policy path from `ResolvedPaths::resolve(..).policy_file` and does not rebuild `config_dir/policy.json`. The consumers are outbound evaluation, explicit judgment and verify, Locate rerank, `mode status`, `policy show`, `key status`, `doctor`, the update notice and installer fresh-default detection. A missing or malformed effective policy fails closed; there is no fallback to the default location.
