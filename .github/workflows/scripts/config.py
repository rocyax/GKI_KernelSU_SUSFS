from dataclasses import dataclass
from typing import Optional
from enum import Enum
import re
import urllib.request
import ssl


def get_susfs_version() -> str:
    """从 susfs 仓库获取版本号"""
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE

    # 尝试多个分支获取版本号
    branches = ["gki-android15-6.6", "gki-android14-6.1", "gki-android13-5.15", "gki-android12-5.10", "main"]
    version_pattern = re.compile(r'#define\s+SUSFS_VERSION\s+"([^"]+)"')

    for branch in branches:
        try:
            url = f"https://raw.githubusercontent.com/ShirkNeko/susfs4ksu/{branch}/kernel_patches/include/linux/susfs.h"
            req = urllib.request.Request(url, headers={'User-Agent': 'Python'})
            with urllib.request.urlopen(req, context=ssl_ctx, timeout=10) as response:
                content = response.read().decode('utf-8')
                match = version_pattern.search(content)
                if match:
                    return match.group(1)
        except Exception:
            continue

    # 如果获取失败，返回默认值
    return "v2.1.0"


# 内核版本号 - 从 susfs 仓库自动获取
KERNEL_VERSION = get_susfs_version()
print(f"SUSFS Version: {KERNEL_VERSION}")


class AndroidVersion(Enum):
    ANDROID12 = "android12"
    ANDROID13 = "android13"
    ANDROID14 = "android14"
    ANDROID15 = "android15"


class KernelVersion(Enum):
    KERNEL_5_10 = "5.10"
    KERNEL_5_15 = "5.15"
    KERNEL_6_1 = "6.1"
    KERNEL_6_6 = "6.6"


class KSUVersion(Enum):
    STABLE = "Stable(标准)"
    DEV = "Dev(开发)"


ANDROID_KERNEL_MAP = {
    AndroidVersion.ANDROID12: [KernelVersion.KERNEL_5_10],
    AndroidVersion.ANDROID13: [KernelVersion.KERNEL_5_10, KernelVersion.KERNEL_5_15],
    AndroidVersion.ANDROID14: [KernelVersion.KERNEL_5_15, KernelVersion.KERNEL_6_1],
    AndroidVersion.ANDROID15: [KernelVersion.KERNEL_6_6],
}

# 仓库配置
KSU_REPO_CONFIG = {"repo_url": "https://github.com/SukiSU-Ultra/SukiSU-Ultra.git",
                    "branch": "main",
                    "setup_script": "https://raw.githubusercontent.com/SukiSU-Ultra/SukiSU-Ultra/main/kernel/setup.sh"}

# SUSFS 仓库配置
SUSFS_REPO_CONFIG = {"repo_url": "https://github.com/ShirkNeko/susfs4ksu.git"}

# SukiSU Patch 仓库配置
SUKISU_PATCH_REPO_CONFIG = {"repo_url": "https://github.com/ShirkNeko/SukiSU_patch.git"}

# AnyKernel3 仓库配置
ANYKERNEL_CONFIG = {"repo_url": "https://github.com/WildPlusKernel/AnyKernel3.git", "branch": "gki-2.0"}

# Kernel Patches 仓库配置
KERNEL_PATCHES_CONFIG = {"repo_url": "https://github.com/Tools-cx-app/kernel_patches.git"}

# Baseband-guard 配置
BBG_CONFIG = {"repo_url": "https://github.com/vc-teahouse/Baseband-guard.git",
              "setup_script": "https://github.com/vc-teahouse/Baseband-guard/raw/main/setup.sh"}

# 工具链配置
TOOLCHAIN_CONFIG = {"aosp_mirror": "https://android.googlesource.com",
                    "build_tools_branch": "main-kernel-build-2024",
                    "mkbootimg_branch": "main-kernel-build-2024"}
LEGACY_FIXES = {
    "android13-5.15-below-123": {"url": "https://github.com/zzh20188/GKI_KernelSU_SUSFS/raw/refs/heads/legacy/fix_5.15.legacy", "min_sub_level": 123},
    "android12-5.10-below-136": {"url": "https://github.com/zzh20188/GKI_KernelSU_SUSFS/raw/refs/heads/legacy/fdinfo.c.patch", "min_sub_level": 136},
}
OP8E_PATCH_URL = "https://github.com/zzh20188/GKI_KernelSU_SUSFS/raw/refs/heads/dev/hmbird_patch.c"
KPM_PATCH_COMMIT = "547ae94bcaec53d030398f857950c64662043a5d"
KPM_PATCH_URL = f"https://raw.githubusercontent.com/ShirkNeko/SukiSU_patch/{KPM_PATCH_COMMIT}/kpm/patch_linux"
KPM_PATCH_SHA256 = "1bd00563e9d8fbbd11a16c0c1c59c5add406e6c5c92557def50f93d6f0aebe2d"

# ---------------------------------------------------------------------------
# KPM post-link binary-injection safety policy
# ---------------------------------------------------------------------------
# The post-link KernelPatch binary patch rewrites early kernel init code
# (kallsyms_lookup_name, memblock_*, paging_init, rest_init, kernel_init,
# tcp_init_sock, copy_process, panic).  A wrong address, incorrect PAC/CFI
# assumption, or relocation error causes a very early boot crash that occurs
# before pstore is populated, leaving no useful diagnostic output.
#
# KPM_BLOCKED_TARGETS: targets where the post-link patch is known to fail
# or has produced a confirmed device boot failure.  patch_kpm_image() raises
# RuntimeError on these targets unless kpm_experimental_override=True.
#
# KPM_EXPERIMENTAL_TARGETS: targets where KPM compiles but has never been
# device-validated.  Build proceeds with a prominent warning; the artifact
# filename is tagged "-EXPERIMENTAL-KPM" to prevent silent promotion.

KPM_BLOCKED_TARGETS: frozenset = frozenset({
    # android14 / 6.1 (GKI 6.1.157 / 2025-12 branch):
    #   A KPM-patched image caused severe boot failure on Pixel 8 (Tensor G3).
    #   The device entered Recovery after fastboot boot; factory reset required.
    #   The non-patched image (CONFIG_KPM=y compiled, no post-link patch) booted.
    #   Post-link binary injection is therefore the strongest differentiating
    #   factor.  The exact failure mechanism is unconfirmed: patcher warnings
    #   ("can't find arm64 relocation table", "no symbol: __cfi_slowpath*")
    #   were observed, but upstream code may continue after these messages and
    #   the specific root cause has not been traced to source.  Blocked until
    #   a patcher+SukiSU version pair is validated on this target.
    ("android14", "6.1"),
})

KPM_EXPERIMENTAL_TARGETS: frozenset = frozenset({
    # These targets have not been device-validated with the post-link patch.
    ("android13", "5.10"),
    ("android13", "5.15"),
    ("android12", "5.10"),
})

# Patcher output patterns that indicate a definitive patch failure.
# These cause patch_kpm_image() to raise RuntimeError regardless of exit code.
#
# NOT in this list (observed in known-working upstream builds):
#   "can't find arm64 relocation table" — upstream may continue successfully
#   "no symbol: __cfi_slowpath" / "__cfi_slowpath_diag" — optional paths;
#       upstream uses report_cfi_failure on 6.1 instead
#
# Only patterns that indicate the patch output is structurally invalid or
# that the patcher explicitly reported failure belong here.
KPM_FATAL_WARNING_PATTERNS: tuple = (
    r"patch(?:ing)?\s+fail(?:ed)?",
    r"unsupported\s+arch(?:itecture)?",
    r"not\s+supported.*kernel",
    r"reloc(?:ation)?\s+fail(?:ed)?",
    r"fatal\s+error",
)

# ---------------------------------------------------------------------------
# Security advisory – KPM default superkey
# ---------------------------------------------------------------------------
# The pinned patch_linux binary (commit 547ae94) embeds kpimg with the
# publicly known superkey "123".  Anyone with a root shell can invoke KPM
# modules using this key.  Changing the superkey requires recompiling kpimg;
# it cannot be done from the build script alone.  Do NOT use KPM-patched
# images on production or daily-driver devices without rebuilding kpimg with
# a secret, device-unique superkey.
KPM_KNOWN_INSECURE_SUPERKEY = "123"
KPM_SUPERKEY_ADVISORY = (
    "SECURITY ADVISORY: the pinned KPM patcher (commit 547ae94) embeds "
    f"kpimg with the default superkey '{KPM_KNOWN_INSECURE_SUPERKEY}'. "
    "This is a publicly known default value and should never be treated as "
    "a secret. The exact attack surface through this SukiSU fork has not "
    "been fully audited. Do not ship KPM-patched images on production or "
    "daily-driver devices without rebuilding kpimg with a device-unique key."
)


@dataclass
class BuildConfig:
    android_version: str
    kernel_version: str
    sub_level: str
    os_patch_level: str
    kernelsu_version: str = "Stable(标准)"
    kernelsu_commit: Optional[str] = None
    susfs_commit: Optional[str] = None
    use_zram: bool = False
    use_kpm: bool = False   # False: compile CONFIG_KPM=n, skip post-link patch
                            # True: compile CONFIG_KPM=y AND apply post-link patch
    kpm_experimental_override: bool = False  # Must be True to build KPM on
                                              # KPM_BLOCKED_TARGETS
    use_bbg: bool = False
    support_op8e: bool = False
    set_default_bbr: bool = False
    make_release: bool = True
    custom_version: Optional[str] = None
    revision: Optional[str] = None
    build_id: Optional[str] = None

    def __post_init__(self):
        self._validate_android_version()
        self._validate_kernel_version()
        self._validate_kernel_android_compat()
        self._validate_sub_level()
        self._validate_kpm_target()
        self._set_build_id()

    def _validate_android_version(self):
        valid = [v.value for v in AndroidVersion]
        if self.android_version not in valid:
            raise ValueError(f"无效的 Android 版本: {self.android_version}. 支持: {', '.join(valid)}")

    def _validate_kernel_version(self):
        valid = [v.value for v in KernelVersion]
        if self.kernel_version not in valid:
            raise ValueError(f"无效的 Kernel 版本: {self.kernel_version}. 支持: {', '.join(valid)}")

    def _validate_kernel_android_compat(self):
        av = AndroidVersion(self.android_version)
        kv = KernelVersion(self.kernel_version)
        if kv not in ANDROID_KERNEL_MAP.get(av, []):
            raise ValueError(f"Android {self.android_version} 不支持 Kernel {self.kernel_version}")

    def _validate_sub_level(self):
        if self.sub_level != "X" and not self.sub_level.isdigit():
            raise ValueError(f"无效的 sub_level: {self.sub_level}")

    def _validate_kpm_target(self):
        """Block post-link KPM patching on targets known to cause boot failure."""
        if not self.use_kpm:
            return
        target = (self.android_version, self.kernel_version)
        if target in KPM_BLOCKED_TARGETS and not self.kpm_experimental_override:
            raise ValueError(
                f"KPM post-link binary injection is BLOCKED for "
                f"{self.android_version}/{self.kernel_version}. "
                f"This target produced critical patcher warnings "
                f"(missing relocation table, missing __cfi_slowpath) "
                f"and a confirmed device boot failure. "
                f"Pass kpm_experimental_override=True / --kpm-experimental "
                f"only if you understand the risk and have a recovery path."
            )

    def _set_build_id(self):
        if self.build_id is None:
            self.build_id = f"{self.android_version}-{self.kernel_version}-{self.sub_level}-{self.os_patch_level}"

    @property
    def config_name(self) -> str:
        return f"{self.android_version}-{self.kernel_version}-{self.sub_level}"

    @property
    def formatted_branch(self) -> str:
        return f"{self.android_version}-{self.kernel_version}-{self.os_patch_level}"

    @property
    def kernel_branch(self) -> str:
        return f"gki-{self.android_version}-{self.kernel_version}"

    def get_susfs_patch_filename(self) -> str:
        return f"50_add_susfs_in_gki-{self.android_version}-{self.kernel_version}.patch"

    def is_lts(self) -> bool:
        return self.sub_level == "X"

    def get_sub_level_int(self) -> Optional[int]:
        return None if self.sub_level == "X" else int(self.sub_level)

    def to_dict(self) -> dict:
        return {
            "android_version": self.android_version,
            "kernel_version": self.kernel_version,
            "sub_level": self.sub_level,
            "os_patch_level": self.os_patch_level,
            "kernelsu_version": self.kernelsu_version,
            "kernelsu_commit": self.kernelsu_commit,
            "use_zram": self.use_zram,
            "use_kpm": self.use_kpm,
            "kpm_experimental_override": self.kpm_experimental_override,
            "use_bbg": self.use_bbg,
            "support_op8e": self.support_op8e,
            "set_default_bbr": self.set_default_bbr,
            "make_release": self.make_release,
            "custom_version": self.custom_version,
            "revision": self.revision,
            "build_id": self.build_id,
        }


def validate_commit_hash(commit_hash: str) -> bool:
    return bool(re.match(r'^[0-9a-f]{7,40}$', commit_hash, re.IGNORECASE))
