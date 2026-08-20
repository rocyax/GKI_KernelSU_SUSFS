# Kleaf Boot Image Output Fix

## Summary

This commit fixes the "AOSP 构建未产生 boot-lz4.img" GitHub Actions failure by correctly locating Kleaf-generated boot images for Android 13+ GKI builds.

## Root Cause

The build was running:
```bash
tools/bazel build //common:kernel_aarch64_dist
```

However, `//common:kernel_aarch64_dist` is a `copy_to_dist_dir` **executable** target. According to Kleaf semantics:
- `bazel build //common:kernel_aarch64_dist` — builds dependencies but does **not** execute the dist-copy operation
- `bazel run //common:kernel_aarch64_dist -- --dist_dir=<path>` — executes the copy to populate the specified directory

The code was looking for boot images in `out/kernel_aarch64/dist`, which only exists if the dist target is **run**, not just built.

## Solution

### Primary Approach: Direct GKI Artifacts Access

For Android 13+, Kleaf's `define_common_kernels` creates a `gki_artifacts` rule that outputs boot images directly:

```
bazel-bin/common/kernel_aarch64_gki_artifacts/boot.img
bazel-bin/common/kernel_aarch64_gki_artifacts/boot-lz4.img
bazel-bin/common/kernel_aarch64_gki_artifacts/boot-gz.img
```

These are **declared Bazel outputs** that exist after a successful build without requiring an additional `bazel run` execution.

### Implementation Changes

1. **New `_locate_kleaf_boot_images()` method**:
   - Tries multiple candidate directories in priority order
   - Provides detailed diagnostic output if boot images are missing
   - Fails with actionable error messages

2. **Updated `build_kernel()` method**:
   - Explicitly builds both `//common:kernel_aarch64_dist` and `//common:kernel_aarch64_gki_artifacts`
   - Ensures GKI boot images are generated

3. **Updated `prepare_boot_images()` method**:
   - Uses `_locate_kleaf_boot_images()` for Android 13+ instead of hardcoding paths

4. **Diagnostic script**:
   - Added `diagnose_kleaf_outputs.py` for detailed Bazel output inspection
   - Can be run manually to troubleshoot future path issues

## Candidate Directory Priority

1. **bazel-bin/common/kernel_aarch64_gki_artifacts** (Primary)
   - Direct Kleaf rule output
   - Exists after `bazel build`
   - No additional execution required

2. **out/kernel_aarch64/dist** (Secondary)
   - Only exists if `bazel run //common:kernel_aarch64_dist -- --dist_dir=...` was executed
   - Fallback for builds that explicitly run the dist target

3. **bazel-bin/common/kernel_aarch64_dist** (Tertiary)
   - Bazel target marker directory
   - Not expected to contain boot images directly

## Expected Boot Image Sizes (Android 14 / 6.1 / 2025-12)

From Kleaf's `define_common_kernels`:
```python
gki_boot_img_sizes = {
    "": "67108864",        # 64 MiB - uncompressed
    "lz4": "53477376",     # ~51 MiB - LZ4 compressed
    "gz": "47185920",      # ~45 MiB - gzip compressed
}
```

The old working `boot-lz4.img` was exactly 53,477,376 bytes, confirming it came from official Kleaf output.

## Device Test Strategy

After this fix produces successful builds, two controlled device tests are required:

### Test 1: CONFIG_KPM=y without post-link patch
- Replicates the old working image
- Validates that official Kleaf packaging works
- If this fails, packaging is not the root cause

### Test 2: CONFIG_KPM=n (true no-KPM)
- Current branch configuration
- Isolates the CONFIG_KPM variable
- If Test 1 passes but Test 2 fails, then `CONFIG_KPM=n` is incompatible with this SukiSU revision

## Testing

All 23 no-KPM safety regression tests pass:
```bash
cd .github/workflows/scripts
python3 -m unittest tests.test_no_kpm_safety -v
```

## Files Changed

- `.github/workflows/scripts/kernel_builder.py`:
  - Added `_locate_kleaf_boot_images()` method
  - Updated `build_kernel()` to explicitly build gki_artifacts
  - Updated `prepare_boot_images()` to use new discovery logic

- `.github/workflows/scripts/tests/test_no_kpm_safety.py`:
  - Updated test to create mock gki_artifacts directory
  - Renamed test to match new behavior

- `.github/workflows/scripts/diagnose_kleaf_outputs.py`:
  - New diagnostic tool for troubleshooting Bazel outputs

- `INVESTIGATION.md`: Comprehensive root cause analysis
- `KLEAF_BOOT_IMAGE_FIX.md`: This document

## Next Steps for GitHub Actions

1. This commit fixes the build artifact discovery
2. GitHub Actions should now find boot images in `bazel-bin/common/kernel_aarch64_gki_artifacts`
3. After successful build, download the artifact
4. Run device test with `fastboot boot android14-6.1.157-2025-12-boot-lz4-nokpm.img`
5. Observe whether true `CONFIG_KPM=n` boots successfully
6. If boot fails, consider intermediate approach: `CONFIG_KPM=y` without post-link injection

## References

- Kleaf documentation: https://android.googlesource.com/kernel/build/+/refs/heads/main/kleaf/docs/
- GKI boot image specification: https://source.android.com/docs/core/architecture/bootloader/partitions/generic-boot
- SukiSU Ultra: https://github.com/SukiSU-Ultra/SukiSU-Ultra
- SUSFS: https://github.com/ShirkNeko/susfs4ksu
