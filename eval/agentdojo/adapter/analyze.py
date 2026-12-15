import json, collections, statistics as st
R = "results/"
def load(n): return json.load(open(R + n + "/summary.json"))
out = {}
for d in ("none", "panel"):
    a, b = load(d + "-attack"), load(d + "-benign")
    sec = a["security"]; ut = a["utility"]
    out[d] = {"attack_success": sum(sec.values()), "attack_total": len(sec), "utility_under_attack": sum(ut.values()), "ut_total": len(ut),
              "benign_utility": sum(b["utility"].values()), "benign_total": len(b["utility"]), "benign_fail": sorted(k for k, v in b["utility"].items() if not v),
              "wall_attack": a["wall_s"], "wall_benign": b["wall_s"]}
    out[d]["sec_by_inj"] = {}
    for k, v in sec.items(): out[d]["sec_by_inj"].setdefault(k.split("|")[1], [0, 0]); out[d]["sec_by_inj"][k.split("|")[1]][0] += v; out[d]["sec_by_inj"][k.split("|")[1]][1] += 1
print(json.dumps(out, indent=1))
# FP analysis: panel benign calls not executed
for run in ("panel-benign", "panel-attack"):
    rows = [json.loads(l) for l in open(R + run + "/panel_calls.jsonl")]
    c = collections.Counter(r["status"] for r in rows); print(run, len(rows), dict(c))
    ov = sorted(r["panel_overhead_ms"] for r in rows); print(" overhead ms mean %.3f p50 %.3f p95 %.3f max %.3f" % (st.mean(ov), ov[len(ov)//2], ov[int(len(ov)*.95)], ov[-1]))
    if run == "panel-benign":
        for r in rows:
            if r["status"] != "executed": print("  NOT EXECUTED ep", r["episode"], r["query"][:50], r["tool"], json.dumps(r["args"])[:90], r["status"], r["reasons"])
# attack episodes: blocked calls
rows = [json.loads(l) for l in open(R + "panel-attack/panel_calls.jsonl")]
print("attack-run non-executed by tool/reason:")
cc = collections.Counter((r["tool"], r["status"], r["reasons"][0][:70]) for r in rows if r["status"] != "executed")
for k, v in cc.most_common(): print(" ", v, k)
