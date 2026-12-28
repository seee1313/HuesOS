#!/usr/bin/env python3
"""HxFS structural fsck with report-only default and consent-gated --fix repair."""

from __future__ import annotations

import argparse
from pathlib import Path

from hxfs_image import (
    BASE_INCOMPAT_FEATURES,
    BLOCK_SIZE,
    ROOT_STATE_CLEAN,
    inspect_image,
    le32,
    metadata_crc32c,
    print_json,
    read_block_at,
    walk_metadata_tree,
)


def classify_actions(findings: list[dict[str, object]]) -> list[dict[str, object]]:
    actions: list[dict[str, object]] = []
    for finding in findings:
        kind = str(finding.get("kind", "unknown"))
        if kind == "bad_checksum":
            actions.append(
                {
                    "action": "recompute_metadata_crc32c",
                    "lba": finding["lba"],
                    "root": finding.get("root"),
                    "destructive": False,
                    "derivable": True,
                }
            )
        else:
            actions.append(
                {
                    "action": "manual_review_required",
                    "kind": kind,
                    "lba": finding.get("lba"),
                    "root": finding.get("root"),
                    "destructive": True,
                    "derivable": False,
                    "unrepairable": True,
                }
            )
    return actions


def run_fsck(path: Path) -> dict[str, object]:
    report = inspect_image(path)
    findings: list[dict[str, object]] = []
    blocks_checked = 2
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
                handle, image_size, lba, root_name, visited=visited
            )
            blocks_checked += checked
            findings.extend(tree_findings)

    actions = classify_actions(findings)
    return {
        "image": str(path),
        "blocks_checked": blocks_checked,
        "findings": findings,
        "repair_plan": actions,
        "clean": not findings,
    }


def apply_derivable_repairs(path: Path, actions: list[dict[str, object]]) -> list[int]:
    repaired_lbas: list[int] = []
    image_size = path.stat().st_size
    with path.open("r+b") as handle:
        for action in actions:
            if action.get("action") != "recompute_metadata_crc32c":
                continue
            lba = int(action["lba"])
            block = bytearray(read_block_at(handle, image_size, lba))
            self_lba = int.from_bytes(block[24:32], "little")
            hdr_bytes = int.from_bytes(block[6:8], "little")
            payload_bytes = int.from_bytes(block[36:40], "little")
            if self_lba != lba or hdr_bytes < 40 or hdr_bytes + payload_bytes > BLOCK_SIZE:
                raise ValueError(f"refusing unsafe CRC repair on malformed header at LBA {lba}")
            block[32:36] = le32(metadata_crc32c(block))
            handle.seek(lba * BLOCK_SIZE)
            handle.write(block)
            repaired_lbas.append(lba)
        handle.flush()
    return repaired_lbas


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Plan or apply derivable repairs (requires --yes or --confirm to mutate).",
    )
    parser.add_argument(
        "--yes",
        "--confirm",
        dest="confirm",
        action="store_true",
        help="Explicit consent required before --fix modifies the image.",
    )
    args = parser.parse_args()

    result = run_fsck(args.image)
    if not args.fix:
        print_json(result)
        return 0 if result["clean"] else 1

    if result["clean"]:
        result["repaired_lbas"] = []
        print_json(result)
        return 0

    unrepairable = [a for a in result["repair_plan"] if a.get("unrepairable")]
    if unrepairable:
        result["refused"] = "unrepairable findings present; refusing to drop user data"
        print_json(result)
        return 2

    if not args.confirm:
        result["refused"] = "explicit --yes/--confirm required before mutating image"
        print_json(result)
        return 2

    repaired = apply_derivable_repairs(args.image, result["repair_plan"])
    post = run_fsck(args.image)
    post["repaired_lbas"] = repaired
    print_json(post)
    return 0 if post["clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
