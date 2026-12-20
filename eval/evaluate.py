"""Measure the detector on eval/dataset.csv: recall, false-block rate, rule coverage, latency.

  python eval/evaluate.py          # rules only; uncertain URLs count as blocked (the gateway fails closed)
  python eval/evaluate.py --llm    # uncertain URLs go to the LLM (provider from LLG_LLM: gemini | on = Claude)
"""
import csv
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from llg.detector import SAFE, UNCERTAIN, classify, rule_check  # noqa: E402

use_llm = "--llm" in sys.argv
rows = list(csv.DictReader(Path(__file__).with_name("dataset.csv").open(encoding="utf-8")))

results = []
for r in rows:
    if use_llm and rule_check(r["url"]).label == UNCERTAIN:
        time.sleep(6)  # ponytail: stay under the Gemini free tier's per-minute limit; drop on a paid key
    t0 = time.perf_counter()
    v = classify(r["url"], use_llm=use_llm)
    ms = (time.perf_counter() - t0) * 1000
    results.append((r, v, ms))


def report(name, subset):
    pos = [x for x in subset if x[0]["label"] == "1"]
    neg = [x for x in subset if x[0]["label"] == "0"]
    blocked = lambda x: x[1].label != SAFE  # SENSITIVE, or UNCERTAIN → fail closed
    tp = sum(map(blocked, pos))
    fp = sum(map(blocked, neg))
    rule_decided = sum(1 for x in subset if x[1].by == "rules" and x[1].label != UNCERTAIN)
    # in --llm mode an UNCERTAIN row also spent time on a failed LLM call: not rule latency
    rule_ms = [x[2] for x in subset if x[1].by == "rules" and (x[1].label != UNCERTAIN or not use_llm)]
    print(f"\n[{name}] {len(pos)} with key, {len(neg)} normal")
    print(f"  recall            {tp}/{len(pos)} = {tp / max(len(pos), 1):.1%}")
    print(f"  false-block rate  {fp}/{len(neg)} = {fp / max(len(neg), 1):.1%}")
    print(f"  rule coverage     {rule_decided}/{len(subset)} = {rule_decided / len(subset):.1%}")
    if rule_ms:
        print(f"  rule latency      median {statistics.median(rule_ms):.3f} ms, "
              f"p99 {sorted(rule_ms)[int(len(rule_ms) * 0.99) - 1]:.3f} ms")
    llm_ms = [x[2] for x in subset if x[1].by == "llm"]
    if llm_ms:
        print(f"  LLM latency       median {statistics.median(llm_ms):.0f} ms over {len(llm_ms)} calls")
    misses = [x for x in pos if not blocked(x)] + [x for x in neg if blocked(x)]
    for r, v, _ in misses:
        kind = "MISSED" if r["label"] == "1" else "FALSE BLOCK"
        print(f"    {kind:11} [{v.label}] {r['url'][:110]}  {'; '.join(v.reasons)[:80]}")


print(f"mode: {'rules + LLM' if use_llm else 'rules only (uncertain → blocked)'}")
report("templated", [x for x in results if x[0]["set"] == "template"])
report("hard cases", [x for x in results if x[0]["set"] == "hard"])
report("all", results)
