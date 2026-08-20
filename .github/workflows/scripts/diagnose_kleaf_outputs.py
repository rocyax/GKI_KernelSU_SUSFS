#!/usr/bin/env python3
"""
Diagnostic script to identify Kleaf/Bazel boot image outputs.

This script should be run immediately after a successful Bazel build
to discover where boot images actually land.
"""

import json
import subprocess
import sys
from pathlib import Path


def find_boot_images(root: Path, max_depth: int = 6) -> list:
    """Recursively search for boot*.img files."""
    results = []

    def search(path: Path, depth: int = 0):
        if depth > max_depth:
            return
        try:
            for item in path.iterdir():
                if item.is_symlink():
                    # Follow bazel-bin, bazel-out symlinks
                    if item.name in {"bazel-bin", "bazel-out", "out"}:
                        search(item.resolve(), depth + 1)
                elif item.is_dir():
                    search(item, depth + 1)
                elif item.is_file() and item.name.startswith("boot") and item.suffix == ".img":
                    results.append({
                        "path": str(item),
                        "size": item.stat().st_size,
                        "name": item.name,
                    })
        except (PermissionError, OSError):
            pass

    search(root)
    return results


def query_bazel_outputs(work_dir: Path) -> dict:
    """Query Bazel for declared outputs of kernel_aarch64_dist target."""
    try:
        result = subprocess.run(
            ["tools/bazel", "cquery", "--output=files", "//common:kernel_aarch64_dist"],
            cwd=work_dir,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode == 0:
            return {
                "success": True,
                "files": result.stdout.strip().splitlines(),
            }
        return {
            "success": False,
            "error": result.stderr,
        }
    except Exception as exc:
        return {
            "success": False,
            "error": str(exc),
        }


def query_gki_artifacts_outputs(work_dir: Path) -> dict:
    """Query Bazel for kernel_aarch64_gki_artifacts outputs."""
    try:
        result = subprocess.run(
            ["tools/bazel", "cquery", "--output=files", "//common:kernel_aarch64_gki_artifacts"],
            cwd=work_dir,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode == 0:
            return {
                "success": True,
                "files": result.stdout.strip().splitlines(),
            }
        return {
            "success": False,
            "error": result.stderr,
        }
    except Exception as exc:
        return {
            "success": False,
            "error": str(exc),
        }


def main():
    if len(sys.argv) < 2:
        print("Usage: diagnose_kleaf_outputs.py <work_dir>")
        sys.exit(1)

    work_dir = Path(sys.argv[1]).resolve()
    if not work_dir.exists():
        print(f"Error: {work_dir} does not exist")
        sys.exit(1)

    report = {
        "work_dir": str(work_dir),
        "filesystem_search": {},
        "bazel_cquery": {},
    }

    # Search filesystem
    print("=== Searching filesystem for boot*.img ===")
    boot_images = find_boot_images(work_dir)
    report["filesystem_search"]["boot_images"] = boot_images

    for img in boot_images:
        print(f"  {img['name']}: {img['size']:,} bytes")
        print(f"    -> {img['path']}")

    if not boot_images:
        print("  No boot*.img files found")

    # Query Bazel
    print("\n=== Querying Bazel for kernel_aarch64_dist outputs ===")
    dist_query = query_bazel_outputs(work_dir)
    report["bazel_cquery"]["kernel_aarch64_dist"] = dist_query

    if dist_query["success"]:
        print(f"  Found {len(dist_query['files'])} declared outputs:")
        for f in dist_query["files"]:
            print(f"    {f}")
    else:
        print(f"  Query failed: {dist_query.get('error', 'Unknown')}")

    print("\n=== Querying Bazel for kernel_aarch64_gki_artifacts outputs ===")
    gki_query = query_gki_artifacts_outputs(work_dir)
    report["bazel_cquery"]["kernel_aarch64_gki_artifacts"] = gki_query

    if gki_query["success"]:
        print(f"  Found {len(gki_query['files'])} declared outputs:")
        for f in gki_query["files"]:
            print(f"    {f}")
    else:
        print(f"  Query failed: {gki_query.get('error', 'Unknown')}")

    # Check key directories
    print("\n=== Checking key directories ===")
    key_dirs = [
        work_dir / "out/kernel_aarch64/dist",
        work_dir / "bazel-bin/common/kernel_aarch64",
        work_dir / "bazel-bin/common/kernel_aarch64_dist",
        work_dir / "bazel-bin/common/kernel_aarch64_gki_artifacts",
    ]

    for d in key_dirs:
        exists = d.exists()
        print(f"  {d.relative_to(work_dir) if exists else d}: {'EXISTS' if exists else 'MISSING'}")
        if exists and d.is_dir():
            contents = list(d.iterdir())
            print(f"    Contains {len(contents)} items")
            imgs = [item.name for item in contents if item.name.endswith(".img")]
            if imgs:
                print(f"    Boot images: {', '.join(imgs)}")

    # Write report
    report_path = work_dir / "kleaf_outputs_diagnostic.json"
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    print(f"\n=== Full report written to: {report_path} ===")


if __name__ == "__main__":
    main()
