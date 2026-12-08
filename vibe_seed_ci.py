#!/usr/bin/env python3
"""Runner-side discovery: pick unseen targets and publish the shard file."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

import vibe_discovery


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", type=int, default=400)
    ap.add_argument("--seen", default="vibe_seen.txt")
    ap.add_argument("--output", default="vibe_targets.json")
    ap.add_argument("--min-targets", type=int, default=200)
    ap.add_argument("--batch", type=int, default=0)
    ap.add_argument("--github-output", default=os.environ.get("GITHUB_OUTPUT", ""))
    args = ap.parse_args()
    seen_path = Path(args.seen)
    seen = set()
    if seen_path.is_file():
        seen = {line.strip().lower() for line in seen_path.read_text(errors="replace").splitlines() if line.strip()}
    fresh = vibe_discovery.collect_targets(args.target, seen=seen, batch_no=args.batch)
    available = int(fresh["available"])
    targets = vibe_discovery.split_shards(fresh["urls"], 50) if available else {}
    Path(args.output).write_text(json.dumps(targets, indent=2))
    if args.github_output:
        with open(args.github_output, "a") as fh:
            fh.write("shards=" + json.dumps([int(k) for k in targets]) + "\n")
            fh.write(f"sites={available}\n")
    print(json.dumps({"sites": available, "shards": len(targets),
                      "builders": fresh.get("builders"), "seen_hosts": len(seen)}, indent=2))
    if available < args.min_targets:
        raise SystemExit(f"seed short: {available} < {args.min_targets}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
