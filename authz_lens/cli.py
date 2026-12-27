"""Command line interface for AuthzLens."""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from collections import Counter, defaultdict

from .analyzer import AUTHZ_RULES, REDIRECT_RULE, scan_plugin

SEV_ORDER = {
    "AUTHZ_NO_GATE": 0,
    "AUTHZ_ROLE_CONFUSION": 1,
    "AUTHZ_NONCE_ONLY": 2,
    "REDIRECT_NO_EXIT": 3,
}


def _plugin_dirs(root: str):
    for name in sorted(os.listdir(root)):
        p = os.path.join(root, name)
        if os.path.isdir(p):
            yield name, p


def cmd_scan(args) -> int:
    target = args.path
    if os.path.isdir(target) and os.path.isfile(os.path.join(target, "plugin.php")) is False:
        pass
    t0 = time.time()
    findings, stats = scan_plugin(target, args.name)
    findings.sort(key=lambda f: (SEV_ORDER.get(f.rule, 9), f.file, f.line))
    print(f"# {stats['plugin']}: {stats['php_files']} php files, "
          f"{stats['files_scanned']} scanned, {stats['handlers']} handlers, "
          f"{len(findings)} findings ({time.time() - t0:.1f}s)")
    for f in findings[: args.limit]:
        print(f"[{f.rule}] {f.file}:{f.line} {f.hook} -> {f.handler} [{f.access}] "
              f"sinks={','.join(f.sinks)} gates={';'.join(f.gates)}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"stats": stats, "findings": [x.as_dict() for x in findings]},
                      fh, ensure_ascii=False, indent=1)
        print(f"wrote {args.json}")
    return 0


def _scan_one(item):
    """Process-pool worker: returns (name, stats, [finding dicts])."""
    name, pdir = item
    try:
        findings, stats = scan_plugin(pdir)
        return name, stats, [f.as_dict() for f in findings]
    except Exception as exc:  # pragma: no cover
        return name, {"error": str(exc)}, []


def cmd_corpus(args) -> int:
    root = args.root
    t0 = time.time()
    plugin_counter = defaultdict(Counter)
    rule_plugins = defaultdict(set)
    rule_findings = Counter()
    cat_counter = Counter()
    access_counter = Counter()
    top = []
    total = Counter()
    out_jsonl = open(args.jsonl, "w", encoding="utf-8") if args.jsonl else None

    items = list(_plugin_dirs(root))
    jobs = max(1, int(getattr(args, "jobs", 1) or 1))
    if jobs > 1:
        from concurrent.futures import ProcessPoolExecutor
        pool = ProcessPoolExecutor(max_workers=jobs)
        results = pool.map(_scan_one, items, chunksize=8)
    else:
        results = (_scan_one(it) for it in items)

    for idx, (name, stats, fdicts) in enumerate(results, 1):
        if "error" in stats:
            print(f"! {name}: {stats['error']}", file=sys.stderr)
            continue
        total["plugins"] += 1
        total["php_files"] += stats["php_files"]
        total["files_scanned"] += stats["files_scanned"]
        total["handlers"] += stats["handlers"]
        total["guarded"] += stats["guarded"]
        per_plugin_hits = 0
        for fd in fdicts:
            f_rule = fd["rule"]
            rule_findings[f_rule] += 1
            rule_plugins[f_rule].add(name)
            per_plugin_hits += 1
            if f_rule in AUTHZ_RULES:
                access_counter[(f_rule, fd["access"])] += 1
                for s in fd["sinks"]:
                    cat_counter[s] += 1
            if out_jsonl:
                out_jsonl.write(json.dumps(fd, ensure_ascii=False) + "\n")
        if per_plugin_hits:
            top.append((per_plugin_hits, name))
        if idx % 200 == 0:
            print(f"... {idx} plugins, {time.time() - t0:.0f}s", flush=True)
    if jobs > 1:
        pool.shutdown()

    if out_jsonl:
        out_jsonl.close()
    top.sort(reverse=True)

    summary = {
        "root": root,
        "elapsed_sec": round(time.time() - t0, 1),
        "totals": dict(total),
        "rule_findings": dict(rule_findings),
        "rule_plugins": {k: len(v) for k, v in rule_plugins.items()},
        "rule_access": {f"{r}|{a}": c for (r, a), c in access_counter.items()},
        "top_sinks": cat_counter.most_common(30),
        "top_plugins": top[:40],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, ensure_ascii=False, indent=1)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="authz-lens",
                                 description="WordPress authorization-gate analyzer")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan one plugin directory")
    s.add_argument("path")
    s.add_argument("--name", default=None)
    s.add_argument("--json", default=None)
    s.add_argument("--limit", type=int, default=40)
    s.set_defaults(func=cmd_scan)

    c = sub.add_parser("corpus", help="scan many plugins and aggregate")
    c.add_argument("root")
    c.add_argument("--json", default=None)
    c.add_argument("--jsonl", default=None)
    c.add_argument("--jobs", type=int, default=1)
    c.set_defaults(func=cmd_corpus)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())