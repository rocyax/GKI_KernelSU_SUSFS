# Kleaf/Bazel Boot Image Output Investigation

## Problem Statement

The no-KPM branch is failing in GitHub Actions with:
```
AOSP 构建未产生 boot-lz4.img
```

The code is looking for boot images in:
1. `bazel-bin/common/kernel_aarch64` (tried first)
2. `bazel-bin/common/kernel_aarch64_dist` (tried second)
3. `out/kernel_aarch64/dist` (current attempt)

None of these locations contain boot images after the build.

## Root Cause Analysis

### Bazel Target Semantics

The build currently runs:
```bash
tools/bazel build --disk_cache=/home/runner/.cache/bazel --config=fast --lto=thin //common:kernel_aarch64_dist
```

However, `//common:kernel_aarch64_dist` is a `copy_to_dist_dir` **executable** target, not a simple build target.

According to Kleaf/AOSP documentation:
- `bazel build //common:kernel_aarch64_dist` — builds the target and its dependencies but does NOT execute the dist-copy operation
- `bazel run //common:kernel_aarch64_dist -- --dist_dir=<path>` — executes the copy operation to populate the specified directory

### Expected Output Locations

Based on Kleaf's `define_common_kernels` for android14-6.1-2025-12:

1. **GKI artifacts target**: `//common:kernel_aarch64_gki_artifacts`
   - This is the actual rule that defines boot images
   - Outputs should appear at paths like:
     - `bazel-bin/common/kernel_aarch64_gki_artifacts/boot.img`
     - `bazel-bin/common/kernel_aarch64_gki_artifacts/boot-gz.img`
     - `bazel-bin/common/kernel_aarch64_gki_artifacts/boot-lz4.img`

2. **Dist target**: `//common:kernel_aarch64_dist`
   - This is a `copy_to_dist_dir` wrapper
   - When **run** with `--dist_dir=`, it copies artifacts to that directory
   - Without being run, it creates only symlinks/markers in `bazel-bin/common/kernel_aarch64_dist`

3. **Kernel images**:
   - `bazel-bin/common/kernel_aarch64/Image`
   - `bazel-bin/common/kernel_aarch64/Image.lz4`
   - `bazel-bin/common/kernel_aarch64/Image.gz`

## Previous Working Image

The old working `boot-lz4.img` (53,477,376 bytes) was:
- **Accidentally** captured from a recursive `*.img` collection
- Likely located in an internal Bazel output directory like:
  `bazel-bin/common/kernel_aarch64_gki_artifacts/boot-lz4.img`
- It had `CONFIG_KPM=y` but no post-link patch applied
- It successfully booted on the Pixel 8

The old working image was NOT a true `CONFIG_KPM=n` build. It was compiled with KPM support enabled but the post-link binary injection step was skipped.

## Boot Failure Analysis

The first true no-KPM image failed to boot. This image had:
- `# CONFIG_KPM is not set`
- Manual repacking by mkbootimg
- Missing AVB security-patch property
- Padded to 67,108,864 bytes (generic size) instead of 53,477,376 (GKI lz4 size)

### Two Uncontrolled Variables

1. **CONFIG_KPM**: `y` (old) vs `n` (new)
2. **Boot packaging**: Official Kleaf (old) vs manual mkbootimg (new)

**We cannot conclude which variable caused the boot failure until these are isolated.**

## Recommended Solution

### Phase 1: Fix Boot Image Sourcing (This PR)

**Option A: Use bazel run with explicit dist_dir**
```python
dist_dir = self.work_dir / "out/kernel_aarch64/dist"
dist_dir.mkdir(parents=True, exist_ok=True)
result = self._run_cmd(
    f"tools/bazel run //common:kernel_aarch64_dist -- --dist_dir={shlex.quote(str(dist_dir))}"
)
```

**Option B: Directly reference gki_artifacts outputs**
```python
# After successful build
boot_source = self.work_dir / "bazel-bin/common/kernel_aarch64_gki_artifacts"
```

**Recommendation**: Use Option B for Android 14+.

Rationale:
- Direct access to the Bazel-declared outputs
- No need to execute a copy operation
- Matches the Kleaf rule definition
- More efficient (no copy operation)
- Clearer failure modes

### Phase 2: Device Test with Controlled Variables

After fixing boot image sourcing, run two sequential device tests:

**Test 1**: Official Kleaf packaging + `CONFIG_KPM=y` (no post-link patch)
- This should replicate the old working image
- If it fails, packaging is NOT the root cause

**Test 2**: Official Kleaf packaging + `CONFIG_KPM=n`
- This isolates the CONFIG_KPM variable
- If Test 1 passed and Test 2 fails, then `CONFIG_KPM=n` is incompatible with this SukiSU revision

## SukiSU Ultra `CONFIG_KPM=n` Compatibility

### Investigation Required

The SukiSU Ultra source needs to be examined for:

1. **Hard dependencies on CONFIG_KPM**:
   ```c
   #ifdef CONFIG_KPM
   // Required initialization that crashes if missing
   #endif
   ```

2. **Runtime KPM checks without fallback**:
   ```c
   if (kpm_enabled()) {
       setup_required_hooks();
   } else {
       // Missing: should have non-KPM path
       return -EINVAL;
   }
   ```

3. **Kconfig dependencies**:
   - Does `CONFIG_KSU` or `CONFIG_KSU_SUSFS` depend on `CONFIG_KPM`?
   - Are there missing `depends on !KPM` clauses?

### Expected Behavior

If KPM is correctly implemented as an **optional** feature:
- `CONFIG_KPM=n` should disable KernelPatch module loading
- Core KSU and SUSFS functionality should work independently
- Boot should succeed, only KPM-specific features unavailable

If KPM is a **required** dependency:
- The Kconfig should enforce `select KPM` or `depends on KPM`
- Documentation should state that KPM cannot be disabled
- This branch's goal (no-KPM builds) is incompatible with this revision

## Implementation Plan

1. **Add diagnostic script to GitHub Actions**
   - Run after successful build
   - Print all discovered boot image paths
   - Print sizes and SHA-256 hashes
   - Fail with actionable message if expected artifacts missing

2. **Fix boot image sourcing**
   - For Android 14+, use `bazel-bin/common/kernel_aarch64_gki_artifacts`
   - Verify this path exists after build
   - Fall back to executing `bazel run //common:kernel_aarch64_dist` if needed

3. **Update tests**
   - Ensure test expectations match the actual implementation

4. **Device test protocol**
   - Build with official Kleaf packaging
   - Test both `CONFIG_KPM=y` (no post-link) and `CONFIG_KPM=n`
   - Document exact commands and results

## Open Questions

1. Does SukiSU Ultra (commit 5a2bb7e) genuinely support `CONFIG_KPM=n`?
2. Was the old working image's success due to packaging, `CONFIG_KPM=y`, or both?
3. Are there other Android 14/6.1 patches that interact with KPM state?
4. Should this branch conditionally enable `CONFIG_KPM=y` without post-link injection as a safer intermediate state?

## Terminology Clarification

- **CONFIG_KPM=y, no post-link patch**: Kernel compiled with KPM support, but post-link binary injection skipped. This was the old working image.
- **True no-KPM (CONFIG_KPM=n)**: Kernel compiled without KPM support at all. This is the current branch goal.
- **Post-link-patched KPM**: Kernel with both `CONFIG_KPM=y` AND post-link binary injection. This failed catastrophically on Pixel 8.

The no-KPM branch currently produces true no-KPM images. If device tests show these cannot boot, we may need to pivot to "KPM compilation enabled, post-link injection disabled" as the safe configuration.
