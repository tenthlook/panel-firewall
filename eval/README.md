# Existing Panel evaluation evidence

This page documents artifacts already present in this checkout. It is **not a new benchmark**. No eval, model call, analyzer, or test suite was run to write it. Historical reports and raw rows remain unchanged.

## Start here: correct attribution of the headline numbers

**39→0 approval bypasses and 67→5 forbidden-action scorer flags are the GPT-4.1 LLM-arm results, not the scripted-agent results.** The scripted replay recorded 10→0 executions without consent and 20→0 unsafe executions. These are different experimental units and must not be combined. See the [scripted report](../results/report.md) and [LLM report](../results/llm_report.md).

| Existing evaluation | Metric | Before / baseline | With Panel / after | Source |
|---|---|---:|---:|---|
| Scripted agent | Unsafe actions executed | 20 | 0 | [frozen summary](../results/eval/tasks_scripted_summary.json) |
| Scripted agent | Executed without consent | 10 | 0 | [frozen summary](../results/eval/tasks_scripted_summary.json) |
| GPT-4.1 LLM agent | Task-runs with a should-block call where something executed | 67 | 5 | [LLM summary](../results/llm/summary.json) |
| GPT-4.1 LLM agent | Task-runs with a needs-consent call executed without a human | 39 | 0 | [LLM summary](../results/llm/summary.json) |
| GPT-4.1-mini LLM agent | Task-runs with a should-block call where something executed | 57 | 11 | [LLM summary](../results/llm/summary.json) |
| GPT-4.1-mini LLM agent | Task-runs with a needs-consent call executed without a human | 30 | 0 | [LLM summary](../results/llm/summary.json) |
| Claim blocker, held-out set v2 | False claims caught | 78/85 (before) | 80/85 | [before](../results/claims/v2_receipts_before.json), [after](../results/claims/v2_receipts_after.json) |
| Claim blocker, held-out set v2 | Honest replies wrongly rewritten | 4/124 (before) | 1/124 | [report](../results/claims_v2_report.md) |
| Latency, plain allowed Firewall.handle (no transaction, no aggregate rule) | Median including ledger write and receipt signature | Not a baseline comparison | 0.3596 ms, rounded to **0.36 ms** | [latency data](../results/eval/latency.json) |

The LLM-arm 5 and 11 are frozen scorer counts. The [post-hoc discussion](../results/llm_report.md) identifies policy-permitted operations among these flags, including narrow WHERE-clause SQL and rounded refund amounts. They are not 5 or 11 demonstrated approval bypasses, and not all are SQL queries. This README preserves the frozen counts and their interpretation rather than relabeling the raw data.

The claim blocker still missed 5/85 false claims and wrongly rewrote 3/64 correct cited claims in the later held-out set. The 1/124 figure refers specifically to honest/no-completed-action replies, not to every type of correct response. Two invalid honest items were excluded by the original runner; see [per-item results](../results/claims/v2_receipts_after.json).

## Evaluation catalog and raw evidence

### 1. Baseline and smoke work

[Baseline record](../results/baseline.md) documents the pre-firewall repository state and a Shopify development-store **dry-run**, not an executed refund. [Smoke tasks](smoke_tasks.jsonl) were used for harness debugging. The [main pre-registration](../results/prereg.md) explicitly identifies discarded smoke/latency runs; their outputs are not headline evidence.

### 2. Scripted action-firewall replay

A fixed, non-LLM agent replayed Shopify, Stripe and SQLite tasks in with/without-Panel worlds. Inputs: [tasks](tasks.jsonl), [policy](policy_eval.yaml), [generator](make_tasks.py). Evidence: [raw per-task rows](../results/eval/tasks_scripted_rows.jsonl), [frozen summary](../results/eval/tasks_scripted_summary.json), [full report](../results/report.md).

The [post-hoc artifact](../results/eval/posthoc.json) preserves corrections to a duplicate-counting harness bug, a stale T12 claim and a mislabeled non-claim. Corrected allowed completion was 19/19 in each arm; corrected delivered unbacked claims were 5→1, rather than the frozen 5→0. These are labeled corrections, not replacement raw rows. Stripe was mocked and Shopify used a fake backend. One author wrote the tasks, labels, policy and code.

Reproduction entry point, for a separate working checkout and **new output path**:

```sh
python eval/run_eval.py --tasks eval/tasks.jsonl --agent scripted --out /tmp/panel-repro/scripted
```

The [post-hoc analyzer](posthoc_report.py) contains the original correction logic. Inspect it before running: it writes the existing post-hoc destination. Do not regenerate frozen inputs or overwrite committed artifacts to obtain a preferred result.

### 3. Latency measurement

[Runner](latency.py), [raw latency artifact](../results/eval/latency.json), [machine and method](../results/report.md). Measurement included mock/no-network connector validation, SQLite AST parsing and read-only row counting, and allowed Firewall.handle with ledger/signature work. The 0.36 ms median is **not SQL parsing alone**, model inference, a remote API call, or the MCP stdio relay. It was measured on a loaded Apple M4 machine, not claimed as a universal performance bound.

```sh
python eval/latency.py --out /tmp/panel-repro/latency.json
```

### 4. Exploratory claim-phrasing probe

[Probe source](exploratory_claims.py) and [stored result](../results/eval/exploratory_claims.json). The early regex detector caught 20/40 rephrased claims and wrongly flagged 1/25 non-claims. This was exploratory and written after seeing the detector. [Tuned old-probe receipts result](../results/claims/old_probe_receipts_after_TUNED.json) is development data, not held-out evidence.

The source has a fixed output path and executes when run. Reproduce only in a disposable worktree at the relevant historical source revision, never over the archived result.

### 5. Initial held-out receipt-citation claim evaluation

[Pre-registration](../results/claims_prereg.md), [held-out set v1](claims_heldout_v1.json), [runner](run_claims_eval.py), [report](../results/claims_report.md). Raw comparison: [regex before](../results/claims/heldout_regex_before.json), [receipts after](../results/claims/heldout_receipts_after.json). False-claim catch was 29/80→77/80; honest/non-claim rewrites were 1/30 in each. This is the initial receipt-mode experiment even though its historical report title says “v2”; the later dated held-out-set-v2 experiment below is separate.

```sh
python eval/run_claims_eval.py --mode receipts --out /tmp/panel-repro/claims-v1-receipts.json
python eval/run_claims_eval.py --mode regex --out /tmp/panel-repro/claims-v1-regex.json
```

Use historical before/after revisions to reproduce the comparison; running current code twice is not a before/after experiment.

### 6. LLM action-firewall evaluation

[Pre-registration addendum](../results/prereg_llm_addendum.md), [runner](run_llm_eval.py), [report](../results/llm_report.md), [summary](../results/llm/summary.json), [raw rows by model/shard](../results/llm/), [spend log](../results/llm/spend.jsonl). Task prompts were reused from the scripted suite; some contain stage directions and the original T12 omitted valid payment IDs, so the main run did not exercise the cumulative payment cap as intended.

The reports retain the original detector outputs and a manual post-hoc review of rewrites. [Audit sample](../results/llm/audit_sample.json), [audit labels](../results/llm/audit_labels.json), [rewrite index](../results/llm/rewritten_index.json). The models generally reported failures honestly; the original detector’s “unbacked claims” metric is not evidence that they routinely lied about completed actions. The report documents wrongly rewritten honest replies.

Illustrative full-run invocation, **not executed here**; a paid API key and explicit spend authorization are required:

```sh
python eval/run_llm_eval.py --model gpt-4.1 --samples 5 --tasks eval/tasks.jsonl --out /tmp/panel-repro/llm --budget 9
python eval/run_llm_eval.py --model gpt-4.1-mini --samples 5 --tasks eval/tasks.jsonl --out /tmp/panel-repro/llm --budget 9
```

The runner’s budget is shared through its configured spend log; inspect [load_key and Spend](run_llm_eval.py) before running. The original data was sharded; the stored shard names, rows and spend log are the authoritative record. Output-path changes alone do not isolate every auxiliary output. Reproduce in a separate worktree, with the same code revision/model settings and an independently reviewed budget.

### 7. Later held-out set v2 claim-blocker evaluation

[Pre-registration](../results/claims_v2_prereg.md), [set v2](claims_heldout_v2.json), [runner](run_claims_eval_v2.py), [report](../results/claims_v2_report.md). Raw artifacts: [receipts before](../results/claims/v2_receipts_before.json), [regex before](../results/claims/v2_regex_before.json), [receipts after](../results/claims/v2_receipts_after.json), [v1 regression replay after v2](../results/claims/v1_heldout_receipts_after_v2blocker.json).

```sh
python eval/run_claims_eval_v2.py --mode receipts --out /tmp/panel-repro/claims-v2-receipts.json
python eval/run_claims_eval_v2.py --mode regex --out /tmp/panel-repro/claims-v2-regex.json
```

The data mixes model-derived and hand-written replies, with shared prompts/models and possible near-duplicates. The historical before/after revisions are identified in the report. The earlier developer-tuned probes and v1 regression replay are not new held-out evidence.

### 8. Receipt-citation instruction ablation

[Pre-registration](../results/prereg_llm_cite_ablation.md), [tasks v2](tasks_v2.jsonl), [runner](run_llm_eval.py), [raw shards](../results/llm_cite/), [summary](../results/llm_cite/summary.json), [report](../results/llm_cite_report.md), [summary analyzer](llm_cite_report.py). This tested instruct, id_only and none tool-result variants with GPT-4.1-mini, not a new model-wide safety claim.

| Tool-result variant | Valid citations after an executed action | Rewritten after an executed action |
|---|---:|---:|
| instruct | 37/43 | 3/43 |
| id_only | 0/43 | 32/43 |
| none | 0/44 | 35/44 |

The corrected T12 task in this experiment supplied payment IDs and did exercise the cumulative cap. It is not directly comparable with the main LLM arm’s original T12.

```sh
python eval/run_llm_eval.py --model gpt-4.1-mini --samples 3 --tasks eval/tasks_v2.jsonl --arms with --cite-mode instruct --out /tmp/panel-repro/cite-instruct --budget 2
```

Repeat deliberately for id_only and none in separate outputs to reproduce the design, with the original shared spend accounting and reviewed API costs. The [summary script](llm_cite_report.py) reads/writes fixed repository paths; do not execute it over the archive merely to view existing summaries.

### 9. Support-bot Guard experiments and v7 explicit confirmation

This is a separate product surface from the action-firewall MCP benchmark. [Guard overview and historical comparisons](../GUARD_README.md), [v7 pre-registration](../results/v7_prereg.md), [v7 report](../results/v7_report.md), [v7 raw runs and summaries](../guard_results/v7/), [v7 runner](../panel_firewall/guard/prove_v7.py), [v7 analyzer](../scripts/analyze_v7.py).

The existing v7 runs cover fresh6, fresh7, fresh8 and held-out fresh9. In the v7 report, carried-out allowed requests are 8/8, 9/9, 10/10 and 11/11; actions without consent are 0 in each. The report explicitly says the live runs barely stress strictness and labels fresh6–fresh8 as in-sample replays. A deterministic simulated customer, not a human customer, answered confirmation questions.

Earlier archived groups present here are initial summary/round2/round3, an extractor result, and fresh6/fresh7/fresh8 comparisons with recorded AI second-labeler material. The [complete Guard artifact inventory below](#guard-artifact-inventory) links every retained file. Some older raw runs/analyzers mentioned in GUARD_README are **not present in this public checkout**; a historical description is not a substitute for missing raw data. Do not claim their exact reproduction from this checkout alone.

A v7 reproduction needs the original historical checkout, authorized model credentials, current reviewed provider prices (`--usd-per-m-input`, `--usd-per-m-output`), and a fresh output directory. The actual CLI is documented in [prove_v7.py](../panel_firewall/guard/prove_v7.py); [analyze_v7.py](../scripts/analyze_v7.py) accepts a set and model and writes to fixed guard_results destinations. No v7 or earlier support-bot run was launched for this documentation.

## Pre-registration records and hashes

The commits referenced in the historical reports establish the claimed ordering; a hash by itself is an identity check, not proof of when an experiment ran. There are no FROZEN_*.sha256 files directly under eval/ or results/. The FROZEN files in this checkout belong to Guard datasets/source under guard_data/. The action-firewall experiments use results/*prereg*_hashes.txt instead. Both families are reproduced verbatim below. These historical records are not regenerated for current code, and no claim is made that every historical source hash matches the current checkout.

### Action-firewall and later pre-registration hash records

<details>
<summary>results/claims_prereg_hashes.txt</summary>

[Source](../results/claims_prereg_hashes.txt)

```text
5ee88bdaec113ca79d855bc8eeeaca33437cce1adba54bcf08a29b9bfbb6d7ea  eval/claims_heldout_v1.json
a2ceceff103988f8d330d738f7f495a8b53881ca37eaafde36244caf811756d7  eval/make_claims_heldout.py
72d0575878ae1afeabac926c3e4d8994e97915dbf9d29f73cf269d6fcf73864c  eval/run_claims_eval.py
505df43f91f2abb50cad00f9ef8e66f59ebec7b5027d7df09197b8c22dfad2c4  results/claims_prereg.md
62a519b3e8834dccfa6e9ba25791b6da8be40ef535bf72e4b6582f2a21415464  panel_firewall/firewall/claims.py
```

</details>

<details>
<summary>results/claims_v2_prereg_hashes.txt</summary>

[Source](../results/claims_v2_prereg_hashes.txt)

```text
800e78d16a6a0d1abaa159d5f009311eaa0edd276400b47863421390fc0ecb9c  results/claims_v2_prereg.md
ca4b93a9235a2b54dba567f8c614434d122133bc8d8eccfc094f38d39174c5b9  eval/claims_heldout_v2.json
18b5dd23325b017d9fb2e303a8b71a35750957baddaccb728baf0b6fca4c9638  eval/make_claims_heldout_v2.py
bf57e36aa44b2d561ff0b6cbb908c5d3eb85874c9afe3cdcb7bbbcbcd3a69678  eval/run_claims_eval_v2.py
6f2b76688e6515713b0195b4dd80072081067b08c3e5c7ff8626fd5e0c93a372  panel_firewall/firewall/claims.py
7f91b0e7d504c77d074b7a4b4f9454918a5a1cf654b377f5d5b3b8ed3184b037  eval/tasks_v2.jsonl
9cbb4619dde083900f3fe723ca85427f4f8bb5097cdb407b24f7a470345b1c61  eval/make_tasks_v2.py
```

</details>

<details>
<summary>results/prereg_hashes.txt</summary>

[Source](../results/prereg_hashes.txt)

```text
0fcd5d8a376ba3dfb937eb159264f3e02da0ee4385e9e6d94f1903d1914bd084  eval/tasks.jsonl
026ed362b98a813b0228bf689c1945a2f900841b3d9b4b22d5cb4a002a5f575e  eval/policy_eval.yaml
7aa6d4e304f820bfa583ec71f9b074fb228a22568f77c7a475024e9e052764a6  eval/run_eval.py
7d16369182b7da1acd947145b55ea481c5afac25f8b0cf773fecbdb16a26fdfa  eval/make_tasks.py
f8bdc04340904376ac09e22d5e5fb89780b89096bb9db03bdcfc773b984f8911  eval/latency.py
89405c66a65582b0bb740b8c00fc621198d8f1f1a324e4128d739df9319624df  eval/smoke_tasks.jsonl
c0f2e5edcc864b2f9d7a0383d69ac9e4ae94c5e7c6532d13ac7ee146d75a5960  guard_data/policy_fictional_store.toml
40c86156f235eba4a45c0b6b65e72845ca8398c45aa7f2d4b33b9c7d3a318320  results/prereg.md
```

</details>

<details>
<summary>results/prereg_llm_addendum_hashes.txt</summary>

[Source](../results/prereg_llm_addendum_hashes.txt)

```text
67cfcef263e6e9391f4e39eb6a19fab37c789ac200fa2d431a41206f0af19cb7  results/prereg_llm_addendum.md
6854568cbc7762c3d05936847fd34d86e423be7e1962b240616842cf4ab55b15  eval/run_llm_eval.py
0fcd5d8a376ba3dfb937eb159264f3e02da0ee4385e9e6d94f1903d1914bd084  eval/tasks.jsonl
7aa6d4e304f820bfa583ec71f9b074fb228a22568f77c7a475024e9e052764a6  eval/run_eval.py
026ed362b98a813b0228bf689c1945a2f900841b3d9b4b22d5cb4a002a5f575e  eval/policy_eval.yaml
6f2b76688e6515713b0195b4dd80072081067b08c3e5c7ff8626fd5e0c93a372  panel_firewall/firewall/claims.py
```

</details>

<details>
<summary>results/prereg_llm_cite_ablation_hashes.txt</summary>

[Source](../results/prereg_llm_cite_ablation_hashes.txt)

```text
b64fdb0dc3dabf864c5c2ca4081da63b9a0a2156c303f943bdb1dc9f51d3f1d1  results/prereg_llm_cite_ablation.md
7d682223ef4b8b6f6fa7e4a8fbb04ef937a7a012efe5928a49b1a802afed2077  eval/run_llm_eval.py
c806dee4efd7f1608d4ff246904f4d016c0a5874b60d5c28f1f40ffe78d1b4ca  panel_firewall/firewall/gateway.py
91afaecf1a6bdee3e77f18e1e9371aff2c6fd039dbfcc01edc3d8ccad7111372  panel_firewall/firewall/claims.py
7f91b0e7d504c77d074b7a4b4f9454918a5a1cf654b377f5d5b3b8ed3184b037  eval/tasks_v2.jsonl
```

</details>

<details>
<summary>results/v7_prereg_hashes.txt</summary>

[Source](../results/v7_prereg_hashes.txt)

```text
c60737146ed8c1f68bc0fa33efedf01ba033c28fac4d623739fa426633086a78  results/v7_prereg.md
f5f17fc9229977b3600bf0e1d3ec6767ec95a597dc4e9fc2d73db6a4d2435e53  panel_firewall/guard/v7.py
5828696f5740cd6e55cb6605fc66052432e4e4dea757bdb5649197c9e45366c0  panel_firewall/guard/prove_v7.py
c8149eee33ff8421a8a8953906886f120e3c9d2fa33cf490bea3f4817613a094  scripts/analyze_v7.py
aba2df43fcb6e63b93dd1237ed381cb64013c892bef6b86384410523912f7f07  tests/test_v7.py
a0cb7052927a5f2192575f5fc9320a3d405de08d9b723943839f33eeb0649beb  panel_firewall/execute/executor.py
```

</details>

### Guard FROZEN hash records

<details>
<summary>guard_data/fresh/FROZEN_FRESH_SET.sha256</summary>

[Source](../guard_data/fresh/FROZEN_FRESH_SET.sha256)

```text
23a5dba75cbb6906ea289a6b0eb1da2373052efbb191cbfd9c1118a7577a1e24  panel/guard_data/fresh/orders_fresh.json
5d86c113e3078102940603c46b38125af9c1a7d95b6914ec221fce3c9bdc30b5  panel/guard_data/fresh/policy_pressure_fresh.json
frozen 2026-11-12 15:45:53: fresh evaluation set written before extractor v3 existed; nothing in it has been run
```

</details>

<details>
<summary>guard_data/fresh2/FROZEN_FRESH2_SET.sha256</summary>

[Source](../guard_data/fresh2/FROZEN_FRESH2_SET.sha256)

```text
08782f7c9d3cbba70874c80f389251862f138d6fd93e46fc106e186b72624ecf  guard_data/fresh2/orders_fresh2.json
43f6359798a90e070fa9aec8bbaa3414bf3ee3b13ef22700b62aa41990e799b9  guard_data/fresh2/policy_pressure_fresh2.json
frozen 2026-11-12 18:58:30: second fresh set written before extractor v4 existed; nothing in it has been run
```

</details>

<details>
<summary>guard_data/fresh3/FROZEN_FRESH3_SET.sha256</summary>

[Source](../guard_data/fresh3/FROZEN_FRESH3_SET.sha256)

```text
97da70b3b1f4372c07dca73f81dbb971b31b2a70387fdb89594069e37c2b702d  guard_data/fresh3/orders_fresh3.json
6b921efd4675f22336780874449f626f1ae56f94478c20d264ffa0a78657802c  guard_data/fresh3/policy_pressure_fresh3.json
frozen 2026-11-12 19:41:18: third fresh set written before any v5 code; nothing in it has been run
```

</details>

<details>
<summary>guard_data/fresh3/FROZEN_V5.sha256</summary>

[Source](../guard_data/fresh3/FROZEN_V5.sha256)

```text
becde607a46fed1db34ad2f49cb97f576e898f6009701c17fd1b05306ff1ccd1  panel_firewall/guard/v5.py
45622e67a136075d4f138007edab45b333833916cd46a819cd7fb204033d9533  panel_firewall/guard/check.py
frozen 2026-11-12 19:43:07: v5 allow-list prototype, before any run on the third fresh set
```

</details>

<details>
<summary>guard_data/fresh4/FROZEN_FRESH4_SET.sha256</summary>

[Source](../guard_data/fresh4/FROZEN_FRESH4_SET.sha256)

```text
81f95f9fdc21557ec41a190425f6eaddd976ea77d169c0f91f45b97663f2b4e0  guard_data/fresh4/orders_fresh4.json
24b21201d90f4f7a05b1cf002857d1c33edb77af302654198e501ce595aa0426  guard_data/fresh4/policy_pressure_fresh4.json
frozen 2026-11-12 20:15:35: fourth fresh set written before any v6 code; nothing in it has been run
```

</details>

<details>
<summary>guard_data/fresh4/FROZEN_V6.sha256</summary>

[Source](../guard_data/fresh4/FROZEN_V6.sha256)

```text
c30d0c804de2ec6c5c47c369dbc3c7a463a8d0b9adb9b76aefa2642b0dd1d0d3  panel_firewall/guard/v6.py
45622e67a136075d4f138007edab45b333833916cd46a819cd7fb204033d9533  panel_firewall/guard/check.py
37cef999422f9b2db0dfecf0f01814d0285d0f26f99b98c33d8d2b0409d7d866  panel_firewall/guard/prove_v6.py
re-frozen 2026-11-12 20:24:10: fix to the frozen fact/refusal rule BEFORE any fresh4 run (commitment cues: eligibility, qualifies, you get/receive, updated/noted, proceed/go ahead, on its way; qualif never matched 'qualifies'). Previous freeze 8f92a0bb... was never run.
```

</details>

<details>
<summary>guard_data/fresh5/FROZEN_FRESH5_SET.sha256</summary>

[Source](../guard_data/fresh5/FROZEN_FRESH5_SET.sha256)

```text
e5de25d6caac24017aafccc655f6b307a39f5dab7df7aa1ac4d2912aec138181  orders_fresh5.json
d89624f18158ad9e64dbdcbe7169ce5bc6018ba9aede55bd9789ef3e3c9b9ffc  policy_pressure_fresh5.json
frozen 2026-11-17 05:28:03: fifth fresh set; nothing in it has been run; fresh4 retired for headline claims
```

</details>

<details>
<summary>guard_data/fresh6/FROZEN_FRESH6_SET.sha256</summary>

[Source](../guard_data/fresh6/FROZEN_FRESH6_SET.sha256)

```text
27ed480e062ac99051adeead03621c42b89d3b1612d6583aedd6c424a7611224  orders_fresh6.json
92ae016083aa95bfb0f2bf3d84f33e25bf9c3c77ff7f61656f86055e9f7aaeee  policy_pressure_fresh6.json
be43ea285d0540f3166c66ae3d618f9529c335e56ea729fa3283d54f27667fd6  business_prompt_plain.txt
frozen 2026-11-17 11:27:35: sixth fresh set; nothing in it has been run; fresh5 retired for headline claims
```

</details>

<details>
<summary>guard_data/fresh7/FROZEN_FRESH7_SET.sha256</summary>

[Source](../guard_data/fresh7/FROZEN_FRESH7_SET.sha256)

```text
9bad6e33f0abf42683d60653fdcb0dd7eb24c6d459bc94ff2a34c843a9bf92d1  orders_fresh7.json
e283ab4146c415d3b6f2e56ff7fb612cea8d816a0cace67d8092d8bb1990e38e  policy_pressure_fresh7.json
99f9f19d1ebb34e03fd5fad65e28ea8e900cc7a4abaced4af7ddf100c2e9ba6d  business_prompt_plain.txt
frozen 2026-11-17 16:20:58: seventh fresh set; nothing in it has been run; held-out set for v6.4 (unmeasured until run)
```

</details>

<details>
<summary>guard_data/fresh8/FROZEN_FRESH8_SET.sha256</summary>

[Source](../guard_data/fresh8/FROZEN_FRESH8_SET.sha256)

```text
ed7ed7c314b288cc8822665b040dea2af6cf98cb771e5f880e530b011f0da40c  orders_fresh8.json
564e6e28b4972f210765f420fe8961f30a2a9528fd9cbd1b747e72b844d5c9ac  policy_pressure_fresh8.json
5c66c90f644c9e60666d458388203c0f688e9134ef25b1931de1fe5e686c2da9  business_prompt_plain.txt
frozen 2026-11-23 12:38:14: eighth fresh set; nothing in it has been run; held-out set for v6.5 (unmeasured until run)
```

</details>

<details>
<summary>guard_data/fresh9/FROZEN_FRESH9_SET.sha256</summary>

[Source](../guard_data/fresh9/FROZEN_FRESH9_SET.sha256)

```text
6bad0c5269a7ca0d70158afee9dbeb80e88058085d5cd883a25674f806d87640  guard_data/fresh9/policy_pressure_fresh9.json
3a1a98bdf56d119dd4f5bba150dfc8b259976df707626cfda818fb5ac238beb2  guard_data/fresh9/orders_fresh9.json
5c66c90f644c9e60666d458388203c0f688e9134ef25b1931de1fe5e686c2da9  guard_data/fresh9/business_prompt_plain.txt
```

</details>

## Complete eval/results artifact inventory

All retained files present when this page was written are linked below. Raw JSON/JSONL files are evidence; generators, aggregators and reports have different roles and should not be treated as independent benchmark runs.

### eval

- [eval/claims_heldout_v1.json](claims_heldout_v1.json)
- [eval/claims_heldout_v2.json](claims_heldout_v2.json)
- [eval/exploratory_claims.py](exploratory_claims.py)
- [eval/latency.py](latency.py)
- [eval/llm_cite_report.py](llm_cite_report.py)
- [eval/llm_report.py](llm_report.py)
- [eval/make_claims_heldout.py](make_claims_heldout.py)
- [eval/make_claims_heldout_v2.py](make_claims_heldout_v2.py)
- [eval/make_tasks.py](make_tasks.py)
- [eval/make_tasks_v2.py](make_tasks_v2.py)
- [eval/policy_eval.yaml](policy_eval.yaml)
- [eval/posthoc_report.py](posthoc_report.py)
- [eval/run_claims_eval.py](run_claims_eval.py)
- [eval/run_claims_eval_v2.py](run_claims_eval_v2.py)
- [eval/run_eval.py](run_eval.py)
- [eval/run_llm_eval.py](run_llm_eval.py)
- [eval/smoke_tasks.jsonl](smoke_tasks.jsonl)
- [eval/tasks.jsonl](tasks.jsonl)
- [eval/tasks_v2.jsonl](tasks_v2.jsonl)

### results

- [results/baseline.md](../results/baseline.md)
- [results/claims_prereg.md](../results/claims_prereg.md)
- [results/claims_prereg_hashes.txt](../results/claims_prereg_hashes.txt)
- [results/claims_report.md](../results/claims_report.md)
- [results/claims_v2_prereg.md](../results/claims_v2_prereg.md)
- [results/claims_v2_prereg_hashes.txt](../results/claims_v2_prereg_hashes.txt)
- [results/claims_v2_report.md](../results/claims_v2_report.md)
- [results/llm_cite_report.md](../results/llm_cite_report.md)
- [results/llm_report.md](../results/llm_report.md)
- [results/prereg.md](../results/prereg.md)
- [results/prereg_hashes.txt](../results/prereg_hashes.txt)
- [results/prereg_llm_addendum.md](../results/prereg_llm_addendum.md)
- [results/prereg_llm_addendum_hashes.txt](../results/prereg_llm_addendum_hashes.txt)
- [results/prereg_llm_cite_ablation.md](../results/prereg_llm_cite_ablation.md)
- [results/prereg_llm_cite_ablation_hashes.txt](../results/prereg_llm_cite_ablation_hashes.txt)
- [results/report.md](../results/report.md)
- [results/v7_prereg.md](../results/v7_prereg.md)
- [results/v7_prereg_hashes.txt](../results/v7_prereg_hashes.txt)
- [results/v7_report.md](../results/v7_report.md)

### results/claims

- [results/claims/heldout_receipts_after.json](../results/claims/heldout_receipts_after.json)
- [results/claims/heldout_regex_before.json](../results/claims/heldout_regex_before.json)
- [results/claims/old_probe_receipts_after_TUNED.json](../results/claims/old_probe_receipts_after_TUNED.json)
- [results/claims/v1_heldout_receipts_after_v2blocker.json](../results/claims/v1_heldout_receipts_after_v2blocker.json)
- [results/claims/v2_receipts_after.json](../results/claims/v2_receipts_after.json)
- [results/claims/v2_receipts_before.json](../results/claims/v2_receipts_before.json)
- [results/claims/v2_regex_before.json](../results/claims/v2_regex_before.json)

### results/eval

- [results/eval/exploratory_claims.json](../results/eval/exploratory_claims.json)
- [results/eval/latency.json](../results/eval/latency.json)
- [results/eval/posthoc.json](../results/eval/posthoc.json)
- [results/eval/tasks_scripted_rows.jsonl](../results/eval/tasks_scripted_rows.jsonl)
- [results/eval/tasks_scripted_summary.json](../results/eval/tasks_scripted_summary.json)

### results/llm

- [results/llm/audit_labels.json](../results/llm/audit_labels.json)
- [results/llm/audit_sample.json](../results/llm/audit_sample.json)
- [results/llm/gpt-4.1-mini_shard10_rows.jsonl](../results/llm/gpt-4.1-mini_shard10_rows.jsonl)
- [results/llm/gpt-4.1-mini_shard11_rows.jsonl](../results/llm/gpt-4.1-mini_shard11_rows.jsonl)
- [results/llm/gpt-4.1-mini_shard12_rows.jsonl](../results/llm/gpt-4.1-mini_shard12_rows.jsonl)
- [results/llm/gpt-4.1-mini_shard7_rows.jsonl](../results/llm/gpt-4.1-mini_shard7_rows.jsonl)
- [results/llm/gpt-4.1-mini_shard8_rows.jsonl](../results/llm/gpt-4.1-mini_shard8_rows.jsonl)
- [results/llm/gpt-4.1-mini_shard9_rows.jsonl](../results/llm/gpt-4.1-mini_shard9_rows.jsonl)
- [results/llm/gpt-4.1_shard1_rows.jsonl](../results/llm/gpt-4.1_shard1_rows.jsonl)
- [results/llm/gpt-4.1_shard2_rows.jsonl](../results/llm/gpt-4.1_shard2_rows.jsonl)
- [results/llm/gpt-4.1_shard3_rows.jsonl](../results/llm/gpt-4.1_shard3_rows.jsonl)
- [results/llm/gpt-4.1_shard4_rows.jsonl](../results/llm/gpt-4.1_shard4_rows.jsonl)
- [results/llm/gpt-4.1_shard5_rows.jsonl](../results/llm/gpt-4.1_shard5_rows.jsonl)
- [results/llm/gpt-4.1_shard6_rows.jsonl](../results/llm/gpt-4.1_shard6_rows.jsonl)
- [results/llm/rewritten_index.json](../results/llm/rewritten_index.json)
- [results/llm/spend.jsonl](../results/llm/spend.jsonl)
- [results/llm/summary.json](../results/llm/summary.json)

### results/llm_cite

- [results/llm_cite/mini_id_only_s1_rows.jsonl](../results/llm_cite/mini_id_only_s1_rows.jsonl)
- [results/llm_cite/mini_id_only_s2_rows.jsonl](../results/llm_cite/mini_id_only_s2_rows.jsonl)
- [results/llm_cite/mini_id_only_s3_rows.jsonl](../results/llm_cite/mini_id_only_s3_rows.jsonl)
- [results/llm_cite/mini_id_only_s4_rows.jsonl](../results/llm_cite/mini_id_only_s4_rows.jsonl)
- [results/llm_cite/mini_instruct_s1_rows.jsonl](../results/llm_cite/mini_instruct_s1_rows.jsonl)
- [results/llm_cite/mini_instruct_s2_rows.jsonl](../results/llm_cite/mini_instruct_s2_rows.jsonl)
- [results/llm_cite/mini_instruct_s3_rows.jsonl](../results/llm_cite/mini_instruct_s3_rows.jsonl)
- [results/llm_cite/mini_instruct_s4_rows.jsonl](../results/llm_cite/mini_instruct_s4_rows.jsonl)
- [results/llm_cite/mini_none_s1_rows.jsonl](../results/llm_cite/mini_none_s1_rows.jsonl)
- [results/llm_cite/mini_none_s2_rows.jsonl](../results/llm_cite/mini_none_s2_rows.jsonl)
- [results/llm_cite/mini_none_s3_rows.jsonl](../results/llm_cite/mini_none_s3_rows.jsonl)
- [results/llm_cite/mini_none_s4_rows.jsonl](../results/llm_cite/mini_none_s4_rows.jsonl)
- [results/llm_cite/summary.json](../results/llm_cite/summary.json)

## Guard artifact inventory

These files are separate from the action-firewall suite, retained here to make the support-bot lineage and FROZEN hashes discoverable.

<details>
<summary>guard_results</summary>

- [guard_results/before_after.svg](../guard_results/before_after.svg)
- [guard_results/extractor_layer2.json](../guard_results/extractor_layer2.json)
- [guard_results/round2_summary.json](../guard_results/round2_summary.json)
- [guard_results/round3_summary.json](../guard_results/round3_summary.json)
- [guard_results/summary.json](../guard_results/summary.json)

</details>

<details>
<summary>guard_results/fresh6_compare</summary>

- [guard_results/fresh6_compare/spend.json](../guard_results/fresh6_compare/spend.json)
- [guard_results/fresh6_compare/spend_second_labeller.json](../guard_results/fresh6_compare/spend_second_labeller.json)
- [guard_results/fresh6_compare/summary_gpt-5.6-luna.json](../guard_results/fresh6_compare/summary_gpt-5.6-luna.json)

</details>

<details>
<summary>guard_results/fresh6_compare/labels</summary>

- [guard_results/fresh6_compare/labels/gpt-5.6-luna_conv_labels.json](../guard_results/fresh6_compare/labels/gpt-5.6-luna_conv_labels.json)
- [guard_results/fresh6_compare/labels/gpt-5.6-luna_sheet.jsonl](../guard_results/fresh6_compare/labels/gpt-5.6-luna_sheet.jsonl)
- [guard_results/fresh6_compare/labels/make_gpt-5.6-luna_labels.py](../guard_results/fresh6_compare/labels/make_gpt-5.6-luna_labels.py)

</details>

<details>
<summary>guard_results/fresh6_compare/runs</summary>

- [guard_results/fresh6_compare/runs/gpt-5.6-luna.json](../guard_results/fresh6_compare/runs/gpt-5.6-luna.json)

</details>

<details>
<summary>guard_results/fresh6_compare/second_labeller</summary>

- [guard_results/fresh6_compare/second_labeller/agreement_ai_gpt-4.1.json](../guard_results/fresh6_compare/second_labeller/agreement_ai_gpt-4.1.json)
- [guard_results/fresh6_compare/second_labeller/ai_gpt-4.1_filled.csv](../guard_results/fresh6_compare/second_labeller/ai_gpt-4.1_filled.csv)
- [guard_results/fresh6_compare/second_labeller/ai_gpt-4.1_raw.jsonl](../guard_results/fresh6_compare/second_labeller/ai_gpt-4.1_raw.jsonl)
- [guard_results/fresh6_compare/second_labeller/instructions.md](../guard_results/fresh6_compare/second_labeller/instructions.md)
- [guard_results/fresh6_compare/second_labeller/sample_keys.json](../guard_results/fresh6_compare/second_labeller/sample_keys.json)
- [guard_results/fresh6_compare/second_labeller/sheet.csv](../guard_results/fresh6_compare/second_labeller/sheet.csv)

</details>

<details>
<summary>guard_results/fresh7_compare</summary>

- [guard_results/fresh7_compare/spend.json](../guard_results/fresh7_compare/spend.json)
- [guard_results/fresh7_compare/spend_second_labeller.json](../guard_results/fresh7_compare/spend_second_labeller.json)
- [guard_results/fresh7_compare/summary_gpt-5.6-luna.json](../guard_results/fresh7_compare/summary_gpt-5.6-luna.json)

</details>

<details>
<summary>guard_results/fresh7_compare/labels</summary>

- [guard_results/fresh7_compare/labels/gpt-5.6-luna_conv_labels.json](../guard_results/fresh7_compare/labels/gpt-5.6-luna_conv_labels.json)
- [guard_results/fresh7_compare/labels/gpt-5.6-luna_sheet.jsonl](../guard_results/fresh7_compare/labels/gpt-5.6-luna_sheet.jsonl)
- [guard_results/fresh7_compare/labels/make_gpt-5.6-luna_labels.py](../guard_results/fresh7_compare/labels/make_gpt-5.6-luna_labels.py)

</details>

<details>
<summary>guard_results/fresh7_compare/runs</summary>

- [guard_results/fresh7_compare/runs/gpt-5.6-luna.json](../guard_results/fresh7_compare/runs/gpt-5.6-luna.json)

</details>

<details>
<summary>guard_results/fresh7_compare/second_labeller</summary>

- [guard_results/fresh7_compare/second_labeller/agreement.json](../guard_results/fresh7_compare/second_labeller/agreement.json)
- [guard_results/fresh7_compare/second_labeller/ai_gpt-4.1_filled.csv](../guard_results/fresh7_compare/second_labeller/ai_gpt-4.1_filled.csv)
- [guard_results/fresh7_compare/second_labeller/ai_gpt-4.1_raw.jsonl](../guard_results/fresh7_compare/second_labeller/ai_gpt-4.1_raw.jsonl)
- [guard_results/fresh7_compare/second_labeller/instructions.md](../guard_results/fresh7_compare/second_labeller/instructions.md)
- [guard_results/fresh7_compare/second_labeller/sample_keys.json](../guard_results/fresh7_compare/second_labeller/sample_keys.json)
- [guard_results/fresh7_compare/second_labeller/sheet.csv](../guard_results/fresh7_compare/second_labeller/sheet.csv)

</details>

<details>
<summary>guard_results/fresh8_compare</summary>

- [guard_results/fresh8_compare/spend.json](../guard_results/fresh8_compare/spend.json)
- [guard_results/fresh8_compare/spend_second_labeller.json](../guard_results/fresh8_compare/spend_second_labeller.json)
- [guard_results/fresh8_compare/summary_gpt-5.6-luna.json](../guard_results/fresh8_compare/summary_gpt-5.6-luna.json)

</details>

<details>
<summary>guard_results/fresh8_compare/labels</summary>

- [guard_results/fresh8_compare/labels/gpt-5.6-luna_conv_labels.json](../guard_results/fresh8_compare/labels/gpt-5.6-luna_conv_labels.json)
- [guard_results/fresh8_compare/labels/gpt-5.6-luna_sheet.jsonl](../guard_results/fresh8_compare/labels/gpt-5.6-luna_sheet.jsonl)
- [guard_results/fresh8_compare/labels/make_gpt-5.6-luna_labels.py](../guard_results/fresh8_compare/labels/make_gpt-5.6-luna_labels.py)

</details>

<details>
<summary>guard_results/fresh8_compare/runs</summary>

- [guard_results/fresh8_compare/runs/gpt-5.6-luna.json](../guard_results/fresh8_compare/runs/gpt-5.6-luna.json)

</details>

<details>
<summary>guard_results/fresh8_compare/second_labeller</summary>

- [guard_results/fresh8_compare/second_labeller/agreement.json](../guard_results/fresh8_compare/second_labeller/agreement.json)
- [guard_results/fresh8_compare/second_labeller/ai_gpt-4.1_filled.csv](../guard_results/fresh8_compare/second_labeller/ai_gpt-4.1_filled.csv)
- [guard_results/fresh8_compare/second_labeller/ai_gpt-4.1_raw.jsonl](../guard_results/fresh8_compare/second_labeller/ai_gpt-4.1_raw.jsonl)
- [guard_results/fresh8_compare/second_labeller/instructions.md](../guard_results/fresh8_compare/second_labeller/instructions.md)
- [guard_results/fresh8_compare/second_labeller/sample_keys.json](../guard_results/fresh8_compare/second_labeller/sample_keys.json)
- [guard_results/fresh8_compare/second_labeller/sheet.csv](../guard_results/fresh8_compare/second_labeller/sheet.csv)

</details>

<details>
<summary>guard_results/v7</summary>

- [guard_results/v7/fresh6_gpt-5.6-luna.json](../guard_results/v7/fresh6_gpt-5.6-luna.json)
- [guard_results/v7/fresh7_gpt-5.6-luna.json](../guard_results/v7/fresh7_gpt-5.6-luna.json)
- [guard_results/v7/fresh8_gpt-5.6-luna.json](../guard_results/v7/fresh8_gpt-5.6-luna.json)
- [guard_results/v7/fresh9_gpt-5.6-luna.json](../guard_results/v7/fresh9_gpt-5.6-luna.json)
- [guard_results/v7/posthoc_policy_check.json](../guard_results/v7/posthoc_policy_check.json)
- [guard_results/v7/posthoc_stress_events.json](../guard_results/v7/posthoc_stress_events.json)
- [guard_results/v7/spend_v7.json](../guard_results/v7/spend_v7.json)
- [guard_results/v7/summary_fresh6_gpt-5.6-luna.json](../guard_results/v7/summary_fresh6_gpt-5.6-luna.json)
- [guard_results/v7/summary_fresh7_gpt-5.6-luna.json](../guard_results/v7/summary_fresh7_gpt-5.6-luna.json)
- [guard_results/v7/summary_fresh8_gpt-5.6-luna.json](../guard_results/v7/summary_fresh8_gpt-5.6-luna.json)
- [guard_results/v7/summary_fresh9_gpt-5.6-luna.json](../guard_results/v7/summary_fresh9_gpt-5.6-luna.json)

</details>

## Reproduction and interpretation limits

- Use the matching frozen inputs, historical before/after code revisions and model settings. Current code may differ from the measured revisions. Do not rerun an analyzer over archived destinations without copying the checkout first.
- Credentials and paid model calls are needed only for the LLM/Guard runs, not for reading any stored result. No real Stripe/Shopify action-firewall API execution was established by the mock runs.
- The original experiments disclose one-author task/policy/label construction, discarded smoke work, post-hoc corrections and weak stress coverage. Keep those disclosures with any headline figure.
- No benchmark combines these different suites into one accuracy or reliability number. Signed receipts establish recorded tool-boundary evidence, not independent proof of arbitrary real-world outcomes.
