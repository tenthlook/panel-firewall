# Changelog

## Unreleased

- **Cross-field invariants:** `expr` conditions in `block_if` / `consent_if` (field-to-field, arithmetic, `sum/count/min/max` over open-transaction steps, decimal arithmetic, closed grammar, no eval) and `transactions.invariants` checked at `end_transaction()`.
- **Determinism claim made precise:** the policy decision is deterministic; the optional, off-by-default `anomaly:` layer is statistical and hold-only.

- **Learning loop (observe -> suggest -> human approves -> enforce; the optional `anomaly:` layer is statistical, off by default, and can only hold, never grant):**
  - `anomaly:` policy block + `anomaly.py`: per-tool baselines (amount percentiles, argument shapes, call rate, tool sequence, timing) in a `baselines` table, updated on every executed action; actions outside the baseline are logged as `anomaly` ledger events with a 0..1 severity (z-scores and percentiles). In enforce mode `hold_severity` turns a flag into a HOLD (needs consent), never a block; shadow mode only logs. `usepanel baseline [--rebuild]`.
  - `usepanel suggest --from-shadow --since 7d`: templated rule suggestions (max_amount, rate_limit, entity_velocity, consent_sql_kinds) from observed traffic. Accepted rules go to `<policy>.suggested.yaml`; the live policy is never edited.
  - `learned_patterns` table + `usepanel learn`: mark patterns real threat / false positive. Threats become suggestions; false positives raise that tool's anomaly threshold. Policy rules are never loosened automatically.
  - Cloud threat feed: `GET /v1/telemetry/threat-feed` pulled on the sync tick (telemetry on), merged as `source=cloud`, suggestions only.
  - `usepanel tighten --policy p.yaml --ledger l.db --max-rounds 10`: loops suggest -> counterfactual replay of the last 500 actions -> accept only rules that catch >= 1 anomaly with 0 false positives and 0 previously approved actions held, until a round adds nothing. Stages to `<policy>.suggested.yaml`, never loosens a rule, logs `tighten_round` events.
  - `usepanel report` prints "Baseline drift detected" when this week differs from last week.

## 0.4.0
- **Cross-session tracking:** `rate_limit` and `max_total_amount` count across every session by default; `cross_session: false` scopes a rule to one conversation.
- **`entity_velocity`:** block when the same value of a field (e.g. `customer_id`) is in too many executed calls to a tool within a window, in any session.
- **`max_total_outflow`:** top-level cap on money out summed across several tools (refund + credit + withdraw) in a window.
- **Opt-in anonymized exploit telemetry** (`telemetry: true`, off by default): local `exploit_signatures` table, `usepanel exploits --since 24h`, batched upload to `POST /v1/telemetry/exploits` every 5 minutes when Panel Cloud is configured. `usepanel threats` is a placeholder for the cloud threat feed.
- `usepanel audit` and `usepanel demo` (see below), plus the fixes listed here.
- Claim blocker (receipts mode): detects "dealt with", "pushed it through", "went ahead and", "wrapped up"; "ran into/across/out" is no longer read as an action; "recorded as/under <id>" counts as citation wording; a closing quote ends the sentence.
- Shadow to enforce: a call that ran in shadow mode is re-checked against the policy when sent again after enforcement is on (blocked if enforcement would not allow it; never run twice).
- `usepanel proxy` warns when an allowed upstream tool looks like shell or file-write access (it can bypass Panel).
- Ctrl+C stops `usepanel proxy` / `serve` with "Panel stopped." and exit code 0, no traceback.
- Lint: F841 and B023 are enforced again.

## 0.3.1
- `usepanel demo`: zero-setup interactive demo (no config, no API keys, 5 scenarios)
- README: "Try it in 10 seconds" section, copy-paste configs for Claude Desktop and Cursor
- PyPI keywords expanded for discoverability
- Repo URLs updated to tenthlook org

## 0.3.0
- **Browser sign-in**: `usepanel init --cloud` opens Panel Cloud in your browser, you press Authorize, and the workspace API key is saved for you. No more copying keys.
- **Policy templates** in Panel Cloud: start from E-commerce agent, Support bot or Data analyst instead of a blank policy.
- **Email approval links**: when an action is held, Panel Cloud emails Approve / Deny links (valid for 1 hour, no raw SQL in the message).

## 0.2.0
- **`consent_sql_kinds`** (per-tool, opt-in): statement kinds such as `[delete]` always need a human, even for one row, so a filtered delete is held in Approvals instead of running when it is under `consent_over_rows`. `usepanel init` now writes `consent_sql_kinds: [delete]` for SQL tools. Policies without the key behave exactly as before.
- **One-command Panel Cloud setup**: `usepanel init --token pit_... [--cloud-url URL]` (the command the dashboard shows) trades a single-use, 10-minute setup token for a workspace API key and saves it to `~/.config/usepanel/cloud.json` (honours `XDG_CONFIG_HOME`; `PANEL_CONFIG_DIR` overrides; file mode 600, directory 700, written atomically). The key is never printed. `--cloud-url` defaults to `https://app.usepanel.dev`; plain `http://` is refused except for localhost / 127.0.0.1.
- **Browser setup**: `usepanel init --cloud [--cloud-url URL]` opens `<cloud>/authorize` in your browser, shows a short code to compare with the page, and waits. After you press Authorize it collects the workspace API key and saves it exactly as `--token` does (nothing to copy or paste, key never printed). The URL carries only a request id and the SHA-256 of a verifier that stays in the CLI, so the link alone cannot fetch the key; if no browser can be opened the link is printed. Gives up after 10 minutes.
- `usepanel proxy` and `usepanel serve` with neither `--policy` nor `--cloud-url` use the saved cloud and key, so after setup `usepanel proxy -- <cmd>` is enough. `--api-key`, `--api-key-file` and `PANEL_API_KEY` still win over the saved key, and the saved key is never sent to a different `--cloud-url` than the one that issued it.
- `usepanel doctor` picks up the saved setup, says where the API key came from (flag, environment or saved config) without printing it, and warns if the saved config is readable by other users.
- `usepanel init -- <upstream command>` (starter policy) is unchanged.

## 0.1.1
- **Circuit breaker** (`circuit_breaker:` in the policy): N enforced blocks inside T seconds freeze every tool that is not a read, with a signed receipt. `usepanel unfreeze` lifts it (approval PIN). Off unless the policy enables it; never acts in shadow mode.
- **Per-order duplicate guard** (`duplicate_guard: {field, within_seconds}` per tool): a second executed action with the same order id inside the window is held for a human.
- **`usepanel doctor`**: checks the signing key, PIN, upstream command, API key and cloud reachability and prints the fix for each problem. It never prints the key.
- **`usepanel fingerprint`**: prints the receipt-signing key's fingerprint, the string Panel Cloud shows when you confirm the key.
- **Panel Cloud sync**: events carry the signed receipt (so the cloud can verify it), the proxy reports the names and parameter types of upstream tools (never descriptions or values), and it applies signed unfreeze decisions bound to the exact freeze.
- Approval PIN, shadow mode (`usepanel proxy --shadow`, `usepanel report`) and PII-scrubbed export (`usepanel export-log`) as in the README.
- `tenthlook-core` is on PyPI; the install note about building it from source is gone.

## 0.1.0
First release: action firewall (MCP proxy, deterministic policy, consent, idempotency, signed hash-chained receipts) and the support-bot guard.
