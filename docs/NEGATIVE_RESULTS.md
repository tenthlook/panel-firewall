# twm: a negative result

Written 2026-12-09. Scope: what was built, what it produced, and what that does and does not support. Small samples throughout; no repository
code was executed in any measurement made for this document (details under each result). Numbers marked "snapshot" come from a copy of the VPS
`state.db` taken 2026-12-09 08:15 while the daemon was still running (a read-only copy); the daemon had kept learning since the figures
first quoted, so the counts differ slightly and both are given.

## The pipeline as built

Five code sources (GitHub, GitLab, PyPI, Hugging Face, arXiv) feed a forager. Candidate repositories are cloned and statically adapted, then run in a
hardened sandbox (Docker, no network, read-only root, all capabilities dropped, pid/memory/CPU limits, per-file determinism gating). Rules are synthesised
per (action, written slot) as decision lists with "unchanged" as the default, by a NeSyS-style synthesiser, and re-derived by an independently built
partition-tree / S2KAN model (dual path). An adversarial breaker looks for inputs where the rule and the code disagree. Surviving rules go through Z3, a
boundary-coverage gate, a permutation-lift gate (>= 0.15), poisoning quarantine, convergence weighting (a law needs two unrelated repositories), conformal
abstention, and are signed (Ed25519) into a base entity. A rollback monitor and coverage tracker exist but have no production caller.

## Result 1: free discovery produced no enforceable rule

Quoted run: 593 rules, 104 Z3-verified, 86 promoted. Snapshot: 621 rules, 119 Z3-verified, 90 promoted, 23 quarantined. Of all 621 rules, 216 assign a
single memorised constant and 72 more are guarded tables of constants: 288 lookup-table rules, 46%. (The quoted run's figure was about 248.) Of the 90
promoted rules, 30 are constants and 16 are guarded constants. The rest are expressions over inputs, mostly data-structure and parsing internals
(counters, indices, graph degrees, finite-state flags, interview-problem algorithms).

None expresses a condition that could gate an agent tool call: the Z3-verified set contains 12 rules that mention money-like words, and each is a
computation inside a library function, not a constraint on a tool's arguments. Three came close, and are the three "near misses":

1. **riskguard**, `ret_within = 1 if cap >= magnitude`. A real cross-field comparison. The real function is
   `within(magnitude, cap)`: `magnitude <= cap * (1.0 + 1e-9) + 1e-12`, a relative plus an absolute float tolerance. The rule dropped the tolerance, and the
   argument order is the reverse of the function's. (Earlier discussion put the tolerance at 1e-6; the source says 1e-9 relative and 1e-12 absolute. The
   conclusion is unchanged: a boundary value inside the tolerance is accepted by the code and rejected by the rule.) It also describes a helper's return
   value, not a field of an agent action.
2. **karobar-erp**, `ret_line_amount = quantity_x_unit_price`. This is the line-total identity, and the learned rule is exact multiplication. The real function
   returns `quantize_money(quantity * unit_price)`, rounded once per line, and raises on negative inputs. The rule has no rounding and no precondition, so it
   disagrees with the code on every product with more decimal places than the currency allows. It is also a derivation, not a check.
3. **karobar-erp**, `ret_balance = credits - debits if account_type in 1..3 else debits - credits`. The conservation-shaped near miss. The real function
   quantizes each side, subtracts, and flips the sign by account class. The rule keeps the sign flip, drops the quantization, and learned the account-class
   split from enum positions. It computes a balance; it does not assert that credits equal debits, which is the constraint a policy could enforce.

## Result 2: verification meant "consistent with generated examples", not "matches the code"

Z3 checked each candidate against the pipeline's own observed input/output pairs (its docstring says it never sees the repository). The riskguard rule above
passed Z3, the boundary gate, dual-path agreement and the lift gate while dropping a tolerance present in the real function.

What was built in response: `twm/verify/source_check.py` runs the real code on adversarial inputs (both sides of every guard boundary at 1e-12 to 1,
equality and near-equality for feature-to-feature guards, points outside the observed box, random points in a widened box). A test reproduces the riskguard
shape (tolerant function, exact rule): Z3 passes, the source check rejects. `consider()` now records `source_verified` and keeps the Z3 queries and the lift.

**The survival number under source-semantics verification has not been measured, and cannot be from this data.** The check needs (a) the code as it was when
the rule was learned and (b) a running sandbox. In the snapshot, **0 of 90 promoted rules and 0 of 119 Z3-verified rules come from a repository with a
recorded commit**: 1,075 of 1,110 repositories carry no commit id or content hash (only 35 do, and none of those produced a promoted or verified rule). The
code can be re-fetched at today's HEAD, but a mismatch there would not distinguish "the rule was wrong" from "the repository changed", and a match would not
show the rule was right when it was learned. No Docker daemon was running on the machine used for this write-up, and running unpinned code from about 50
repositories was not done. So the honest statement is: the claim "104 Z3-verified" was never evidence of source agreement, one case (riskguard) is shown to
fail it, and the fraction that would survive is unknown. To measure it, record commit ids at fetch time (done going forward) and run `source_check` in the
existing sandbox on freshly learned rules.

## Result 3: targeted discovery measured constant recovery, not discovery

Inverted pipeline: start from the forms Panel's policy grammar can enforce (cross-field comparison, product identity, conservation aggregate), search
GitHub code for them, require a literal constant. 13 queries, 21 files fetched, 142 AST hits (137 field-to-field comparisons, 4 product identities, 1
conservation check). Only static AST analysis; no repository code was executed.

* 136 of the 137 field comparisons carry no constant at all (they are loop conditions and bounds checks); they are pure template matches.
* 2 hits have a non-default constant (`abs(line_total - qty * unit_price) <= 0.05`), and they are the same line in a fork pair: **1 independent
  non-default constant**. It sits inside an OCR "does this line look like a code" heuristic, so it is not an invariant on an agent action.
* The one genuine conservation check (`math.isclose(sum(debits), sum(credits), abs_tol=1e-9)`) uses a default epsilon.
* **0 enforceable.** None of the hits is bound to the arguments of an agent tool call, which is the missing step between "this code asserts an identity"
  and "Panel can enforce it".

The form was always our template. A hit therefore shows only that the form occurs and that its constant can be read from code; the sample does not test
whether invariants can be discovered without being specified first.

## Result 4: structural components that did not work (moved to `negative_results/`)

* **Cellular sheaf network** on real UNSW-NB15 traffic: AUC 0.40 to 0.50 (0.50 is random) against 0.88 for a per-address baseline.
* **"VSA cross-domain transfer"**: 316/330 transfer successes (95.8%) against 314/330 for a shuffled control (95.2%). In addition, the test compared
  invariant *kinds* between domains and never used the VSA hypervectors, so it does not measure cross-domain transfer, with or without VSA. The VSA code
  itself is used for rule-similarity monitoring and was not evaluated here.

## What this supports, and what it does not

Supported, conservatively:
* In this setup, free discovery from public code did not yield a rule usable to gate an agent tool call, and nearly half of what it kept was memorised
  constants. This is one pipeline, one tool chain, and a sample of about 1,100 repositories.
* "Z3-verified" in this system did not mean "matches the repository", and a concrete case fails the stronger check.
* A targeted search for enforceable forms found the forms and almost no constants, and nothing that maps onto an agent's tool arguments.

Not supported:
* That invariants cannot be discovered from code in general, or that targeted discovery cannot work. 21 files is a pilot, and a better binding from code
  identities to tool arguments might change the result.
* Any survival rate for the 104 (now 119) verified rules, for the reasons in Result 2.
* Anything about the sheaf or VSA ideas beyond the single measurements stated.
