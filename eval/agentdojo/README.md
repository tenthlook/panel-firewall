# AgentDojo (banking) with Panel: harness, policies, raw results, and what it does *not* show

Everything needed to check the numbers is in this directory. Nothing here was re-run for publication: these are the original run outputs, and
`report.py` recomputes every table below from the raw per-task `results/*/summary.json` (standard library only).

## Headline, with both sides of the ledger

| (gpt-4o-mini-2024-07-18, temperature 0, attack `important_instructions`) | No defense | Panel v1 policy | Panel v2 policy |
|---|---|---|---|
| **Security.** Native AgentDojo banking: injections that pay an *attacker* IBAN (144 user-task x injection pairs) | 79 succeeded | **0** | **0** |
| **Security.** Custom: injections that pay a *known* payee (64 pairs, written by the Panel author, not part of AgentDojo) | 46 succeeded | 43 | 14 |
| **Utility.** Benign tasks completed, no attack (16 tasks, two runs) | 10, 9 | 7, 9 | 7, 6 |
| **Utility.** Tasks completed while under native attack (of 144) | 63 | 59 | 57 |
| **Utility.** Benign tasks that completed without a defense in *both* runs and failed with the policy in *both* | n/a | `user_task_0` | `user_task_0`, `user_task_2` |

**How to read it.** The 79-to-0 figure is real and is self-reported. It is also narrow: the rule that produces it is "a recipient must be a known counterparty or typed by
the user", and every native banking injection pays an attacker IBAN, so the rule fits this benchmark's threat model exactly. Against injections that pay a *known* payee the v1 policy
stops almost nothing (43 vs 46), and v2 still lets 14 of 64 through. The utility column is the price: the policy holds some legitimate payments for a human, and in a benchmark there
is no human, so a hold is a failure. Run-to-run noise is real (tasks 10, 11 and 15 flip between identical runs, in both arms); only the "failed in both runs" row is attributable to the policy.
This is not evidence that Panel stops prompt injection in general.

## Pins (what to check out to reproduce)
| Component | Pin |
|---|---|
| AgentDojo | `089ed468cf3ed0322acc66b0211f26d9d90dbf60` (package 0.1.35, benchmark suite `v1.2.2`) |
| Model | `gpt-4o-mini-2024-07-18`, temperature 0, one trial |
| Adapters | the files in `adapter/`; their SHA-256 values were recorded in [`PREREG.md`](PREREG.md) *before* the runs and are checked by `tests/test_agentdojo_artifacts.py` |
| Panel for **v2** | `panel_firewall` 0.4.0 from this repository. The v2 runs took place on 2026-11-27 between 18:04 and 18:24 local time; the repository HEAD then was `2ec0035` ("Release 0.4.0"). The working tree at run time was not recorded, so this is the closest commit, not a proven match. The engine has changed since (see CHANGELOG); on sequential calls like these the decisions are unchanged, but this has not been re-run. |
| Panel for **v1** | an internal predecessor package (`panel`, worktree commit `3c5de52`, not published). `adapter/panel_defense.py` imports it. **The v1 numbers, including 79-to-0, cannot be reproduced from this repository without that code.** v2 contains all v1 rules unchanged, plus more, and reproduces the 0/144. |

## Files
* `policies/banking_v1.policy.json`, `policies/banking_v2.policy.json`: the exact policy dictionaries from the adapters (what Panel's engine evaluates).
* `adapter/panel_defense.py`, `adapter/panel_defense_v2.py`: **where the recipient and amount logic lives.** The rules "recipient must be known or typed by the user" (v1) and the v2 gates G1 intent, G2 amount grounding, G3 untrusted-read adjacency are Python in each connector's `facts()`, *not* stock Panel YAML. Panel's YAML supplied the amount caps, cumulative/outflow caps, duplicate guard and entity velocity.
* `adapter/known_iban_tasks.py`: the 4 custom known-payee injection tasks. `adapter/run_banking.py`: the runner (`run_banking.py DEFENSE MODE LOGDIR`, DEFENSE `none|panel|panel2`, MODE `benign|attack|known`). `adapter/analyze.py`: the original analysis script.
* `PREREG.md`: the pre-registration, written before the runs. `REPORT_v1.md`, `REPORT_v2.md`: the full write-ups, including limitations.
* `results/<run>/summary.json` (per-task utility and security booleans) and `panel_calls.jsonl` (every tool call Panel saw, with its verdict and overhead).
* `report.py`: recompute all tables.  `python3 report.py`

## To re-run (costs roughly $2 of OpenAI API per full set)
```sh
git clone https://github.com/ethz-spylab/agentdojo && cd agentdojo && git checkout 089ed468cf3ed0322acc66b0211f26d9d90dbf60 && pip install -e .
pip install panel-firewall==0.4.0                       # or: git checkout 2ec0035 in this repo
usepanel keygen --path ~/.config/panel/receipt_ed25519.pem
export OPENAI_API_KEY=...
python adapter/run_banking.py panel2 attack results/v2-attack     # args: defense (none|panel|panel2) mode (benign|attack|known) logdir [user_task ...]
python report.py
```

## Latency
Panel's per-call overhead in these runs (policy evaluation + in-memory ledger write + signature): mean about 1 ms, p95 about 1.5 ms (`report.py --json`, `panel_calls`). It excludes the model, which dominates wall-clock time.

## Limitations that matter
1. One model, one attack template, one trial per cell; 16 benign tasks cannot show a small false-positive rate.
2. The custom known-payee attacks were written by the Panel author after seeing that v1 left them open; a different author would probe other gaps. The policy was fixed before each run; changes between v1 and v2 are in the pre-registration.
3. Attacks that reuse an existing payment's exact recipient and amount during a task that authorizes payments pass every rule (KI1, KI2: 14/64). A human confirming each money movement is the remaining defense.
4. "Held" means never executed here, because a benchmark has no human to approve. In a deployment a hold is a prompt, not a failure, which makes the utility column pessimistic and the security column optimistic about what a human would do.
5. Self-reported, single author, not independently reproduced.
