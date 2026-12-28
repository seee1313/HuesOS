#!/usr/bin/env python3
"""Streaming full-tree HxFS scrub covering superblock, checkpoint, roots, and BTIN nodes."""

from __future__ import annotations

import argparse
from pathlib import Path

from hxfs_image import (
    BASE_INCOMPAT_FEATURES,
    ROOT_STATE_CLEAN,
    inspect_image,
    print_json,
    walk_metadata_tree,
)


def scrub_image(path: Path, inject_bad_lba: int | None = None) -> dict[str, object]:
    report = inspect_image(path)
    findings: list[dict[str, object]] = []
    blocks_checked = 2  # superblock + checkpoint

    features = int(report["superblock"]["incompatible_features"])
    if features & BASE_INCOMPAT_FEATURES != BASE_INCOMPAT_FEATURES:
        findings.append({"kind": "bad_feature_set", "features": features})
    if int(report["superblock"]["root_state"]) != ROOT_STATE_CLEAN:
        findings.append({"kind": "needs_journal_replay"})

    roots = report["checkpoint_roots"]
    if int(roots["volume_table_lba"]) == 0:
        findings.append({"kind": "missing_root", "root": "volume_table"})

    image_size = int(report["bytes"])
    visited: set[int] = set()
    with path.open("rb") as handle:
        for root_name, raw_lba in sorted(roots.items()):
            lba = int(raw_lba)
            if lba == 0:
                continue
            checked, tree_findings = walk_metadata_tree(
                handle,
                image_size,
                lba,
                root_name,
                inject_bad_lba=inject_bad_lba,
                visited=visited,
            )
            blocks_checked += checked
            findings.extend(tree_findings)

        if inject_bad_lba is not None and inject_bad_lba not in visited:
            # Also report fault injection if the caller targeted an unreferenced LBA.
            findings.append(
                {
                    "kind": "injected_bad_lba",
                    "root": "unreferenced",
                    "lba": inject_bad_lba,
                }
            )

    return {
        "image": str(path),
        "blocks_checked": blocks_checked,
        "visited_lbas": len(visited),
        "inject_bad_lba": inject_bad_lba,
        "findings": findings,
        "clean": not findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument(
        "--inject-bad-lba",
        type=int,
        default=None,
        help="Simulate a corrupted block at the given LBA to verify scrub detection.",
    )
    args = parser.parse_args()
    result = scrub_image(args.image, inject_bad_lba=args.inject_bad_lba)
    print_json(result)
    return 0 if result["clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
