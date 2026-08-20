import os
import subprocess
import logging
import re
import hashlib
import json
import datetime
import shlex
import shutil
from pathlib import Path
from typing import Optional, Callable
from dataclasses import dataclass, field

from config import (BuildConfig, KSU_REPO_CONFIG, SUSFS_REPO_CONFIG, SUKISU_PATCH_REPO_CONFIG,
                   ANYKERNEL_CONFIG, KERNEL_PATCHES_CONFIG, BBG_CONFIG, TOOLCHAIN_CONFIG,
                   LEGACY_FIXES, OP8E_PATCH_URL, BUILD_FLAVOR)

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


@dataclass
class BuildResult:
    success: bool
    config: BuildConfig
    message: str = ""
    artifacts: list = field(default_factory=list)
    build_time: Optional[float] = None


class ShellCommand:
    def __init__(self, cwd: Optional[str] = None, env: Optional[dict] = None):
        self.cwd = cwd
        self.env = env or os.environ.copy()

    def run(self, cmd: str, check: bool = True, capture_output: bool = False,
            shell: bool = True, timeout: Optional[int] = None) -> subprocess.CompletedProcess:
        logger.info(f"执行命令: {cmd}")
        try:
            return subprocess.run(cmd, shell=shell, cwd=self.cwd, env=self.env,
                                capture_output=capture_output, text=True, timeout=timeout, check=check)
        except subprocess.CalledProcessError as e:
            logger.error(f"命令执行失败: {e.stderr or str(e)}")
            raise
        except subprocess.TimeoutExpired:
            logger.error(f"命令执行超时: {cmd}")
            raise

    def run_with_callback(self, cmd: str, callback: Optional[Callable] = None) -> str:
        logger.info(f"执行命令: {cmd}")
        process = subprocess.Popen(cmd, shell=True, cwd=self.cwd, env=self.env,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        output_lines = []
        for line in process.stdout:
            line = line.rstrip()
            output_lines.append(line)
            if callback:
                callback(line)
        process.wait()
        if process.returncode != 0:
            raise RuntimeError(f"命令执行失败")
        return "\n".join(output_lines)


class KernelBuilder:
    KERNEL_CONFIG_TEMPLATE = """
# === KernelSU Config ===
CONFIG_KSU=y
# CONFIG_KPM is not set
CONFIG_KSU_SUSFS_SUS_SU=n

# === TMPFS Config ===
CONFIG_TMPFS_XATTR=y
CONFIG_TMPFS_POSIX_ACL=y

# === Network Config ===
CONFIG_IP_NF_TARGET_TTL=y
CONFIG_IP6_NF_TARGET_HL=y
CONFIG_IP6_NF_MATCH_HL=y

# === BBR Config ===
CONFIG_TCP_CONG_ADVANCED=y
CONFIG_TCP_CONG_BBR=y
CONFIG_NET_SCH_FQ=y
CONFIG_TCP_CONG_BIC=n
CONFIG_TCP_CONG_WESTWOOD=n
CONFIG_TCP_CONG_HTCP=n

# === SUSFS Config ===
CONFIG_KSU_SUSFS=y
CONFIG_KSU_SUSFS_SUS_MAP=y
CONFIG_KSU_SUSFS_SUS_MOUNT=y
CONFIG_KSU_SUSFS_AUTO_ADD_SUS_KSU_DEFAULT_MOUNT=y
CONFIG_KSU_SUSFS_AUTO_ADD_SUS_BIND_MOUNT=y
CONFIG_KSU_SUSFS_SUS_KSTAT=y
CONFIG_KSU_SUSFS_TRY_UMOUNT=y
CONFIG_KSU_SUSFS_AUTO_ADD_TRY_UMOUNT_FOR_BIND_MOUNT=y
CONFIG_KSU_SUSFS_SPOOF_UNAME=y
CONFIG_KSU_SUSFS_ENABLE_LOG=y
CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y
CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG=y
CONFIG_KSU_SUSFS_OPEN_REDIRECT=y
"""

    ZRAM_CONFIG_5_10 = "CONFIG_ZSMALLOC=y\nCONFIG_ZRAM=y\nCONFIG_MODULE_SIG=n\nCONFIG_CRYPTO_LZO=y\nCONFIG_ZRAM_DEF_COMP_LZ4KD=y\n"
    ZRAM_CONFIG_COMMON = "CONFIG_CRYPTO_LZ4HC=y\nCONFIG_CRYPTO_LZ4K=y\nCONFIG_CRYPTO_LZ4KD=y\nCONFIG_CRYPTO_842=y\nCONFIG_CRYPTO_LZ4K_OPLUS=y\nCONFIG_ZRAM_WRITEBACK=y\n"

    def __init__(self, config: BuildConfig, workspace: str):
        self.config = config
        self.workspace = Path(workspace)
        self.shell = ShellCommand(cwd=workspace)
        self.env = os.environ.copy()
        self.work_dir = self.workspace / config.config_name
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.susfs_dir = self.workspace / "susfs4ksu"
        self.sukisu_patch_dir = self.workspace / "SukiSU_patch"
        self.anykernel_dir = self.workspace / "AnyKernel3"
        self.kernel_patches_dir = self.workspace / "kernel_patches"
        self.toolchain_dir = self.workspace / "toolchain"
        self.mkbootimg_dir = self.workspace / "mkbootimg"
        self.final_artifacts_dir = self.work_dir / "final-artifacts"
        self._setup_env()

    def _setup_env(self):
        self.env["CONFIG"] = self.config.config_name
        self.env["CCACHE_COMPILERCHECK"] = "%compiler% -dumpmachine; %compiler% -dumpversion"
        self.env["CCACHE_NOHASHDIR"] = "true"
        self.env["CCACHE_HARDLINK"] = "true"
        self.shell.env = self.env

    def _run_cmd(self, cmd: str, **kwargs) -> subprocess.CompletedProcess:
        return self.shell.run(cmd, **kwargs)

    def _chdir(self, path: Path):
        os.chdir(path)
        self.shell.cwd = str(path)

    @staticmethod
    def _sha256_file(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def _apply_patch_strict(self, patch_file: Path, source_dir: Path, label: str):
        """Apply a patch without fuzzy matching and stop on any rejected hunk."""
        self._chdir(source_dir)
        result = self._run_cmd(
            f"patch --batch --forward -p1 --fuzz=0 < {shlex.quote(str(patch_file))}",
            check=False,
        )
        if result.returncode == 0:
            return

        rejects = sorted(source_dir.rglob("*.rej"))
        for reject in rejects:
            try:
                reject_name = reject.relative_to(source_dir)
                reject_content = reject.read_text(errors="replace")
            except OSError as exc:
                logger.error("无法读取补丁拒绝文件 %s: %s", reject, exc)
                continue
            logger.error("=== %s PATCH REJECT: %s ===\n%s", label, reject_name, reject_content)

        raise RuntimeError(f"{label} 补丁未能完整应用，拒绝继续构建部分打补丁的内核")

    @staticmethod
    def _adapt_susfs_patch_for_android_trace_hook(patch_content: str,
                                                   namespace_content: str) -> tuple[str, bool]:
        """Refresh the known namespace.c header hunk used by Android 14/6.1."""
        source_context = (
            '#include "pnode.h"\n'
            '#include "internal.h"\n'
            '#include <trace/hooks/blk.h>\n'
        )
        if source_context not in namespace_content:
            return patch_content, False

        namespace_marker = "diff --git a/fs/namespace.c b/fs/namespace.c\n"
        before, marker, remaining = patch_content.partition(namespace_marker)
        if not marker:
            return patch_content, False

        namespace_patch, next_marker, after = remaining.partition("\ndiff --git ")
        old_header = "@@ -32,10 +32,21 @@"
        old_context = "".join([
            ' #include "pnode.h"\n',
            ' #include "internal.h"\n',
            " \n",
            "+#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n",
        ])
        new_context = "".join([
            ' #include "pnode.h"\n',
            ' #include "internal.h"\n',
            ' #include <trace/hooks/blk.h>\n',
            " \n",
            "+#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n",
        ])
        if old_header not in namespace_patch or old_context not in namespace_patch:
            return patch_content, False

        namespace_patch = namespace_patch.replace(old_header, "@@ -32,11 +32,22 @@", 1)
        namespace_patch = namespace_patch.replace(old_context, new_context, 1)
        suffix = f"{next_marker}{after}" if next_marker else ""
        return f"{before}{marker}{namespace_patch}{suffix}", True

    @staticmethod
    def _adapt_sukisu_faccessat_for_android14_61(
        sucompat_content: str, sucompat_header: str
    ) -> tuple[str, str, bool]:
        """Match SukiSU's faccessat ABI to the Android 14/6.1 SUSFS caller."""
        old_header = """int ksu_handle_faccessat(int *dfd, const char __user **filename_user, int *mode, int *__unused_flags);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0) && defined(CONFIG_KSU_SUSFS)
int ksu_handle_stat(int *dfd, struct filename **filename, int *flags);
#else
int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);
#endif // #if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0) && defined(CONFIG_KSU_SUSFS)
"""
        new_header = """#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0) && defined(CONFIG_KSU_SUSFS)
int ksu_handle_faccessat(int *dfd, struct filename **filename, int *mode, int *__unused_flags);
int ksu_handle_stat(int *dfd, struct filename **filename, int *flags);
#else
int ksu_handle_faccessat(int *dfd, const char __user **filename_user, int *mode, int *__unused_flags);
int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);
#endif // #if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0) && defined(CONFIG_KSU_SUSFS)
"""
        old_implementation = """int ksu_handle_faccessat(int *dfd, const char __user **filename_user, int *mode,
             int *__unused_flags)
{
    char path[sizeof(su_path) + 1] = {0};

    strncpy_from_user(path, *filename_user, sizeof(path));

    if (unlikely(!memcmp(path, su_path, sizeof(su_path)))) {
        if (current_chrooted())
        {
            pr_err("ksu_handle_faccessat: su found but NOT allowed! Because current process is running in chrooted environment\\n");
            return 0;
        }
        pr_info("ksu_handle_faccessat: su->sh!\\n");
        *filename_user = sh_user_path();
    }

    return 0;
}
"""
        new_implementation = """#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
int ksu_handle_faccessat(int *dfd, struct filename **filename, int *mode,
             int *__unused_flags)
{
    if (unlikely(!filename || IS_ERR(*filename) || (*filename)->name == NULL))
        return 0;

    if (likely(memcmp((*filename)->name, su_path, sizeof(su_path))))
        return 0;

    if (current_chrooted())
    {
        pr_err("ksu_handle_faccessat: su found but NOT allowed! Because current process is running in chrooted environment\\n");
        return 0;
    }
    pr_info("ksu_handle_faccessat: su->sh!\\n");
    memcpy((void *)((*filename)->name), sh_path, sizeof(sh_path));
    return 0;
}
#else
""" + old_implementation + """#endif // #if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
"""

        already_fixed = new_header in sucompat_header and new_implementation in sucompat_content
        if already_fixed:
            return sucompat_content, sucompat_header, False

        if sucompat_header.count(old_header) != 1 or sucompat_content.count(old_implementation) != 1:
            raise RuntimeError(
                "SukiSU faccessat 源码与已验证的 Android 14/6.1 兼容补丁不匹配；"
                "拒绝对未知接口进行猜测性修改"
            )

        return (
            sucompat_content.replace(old_implementation, new_implementation, 1),
            sucompat_header.replace(old_header, new_header, 1),
            True,
        )

    @staticmethod
    def _adapt_susfs_patch_for_sukisu_bool_feature(patch_content: str) -> tuple[str, bool]:
        """Keep SUSFS callers consistent with SukiSU's bool feature switch."""
        old_declaration = "+extern struct static_key_true ksu_su_compat_enabled;"
        new_declaration = "+extern bool ksu_su_compat_enabled;"
        old_guard = "+\tif (static_branch_likely(&ksu_su_compat_enabled)) {"
        new_guard = "+\tif (likely(ksu_su_compat_enabled)) {"

        old_counts = (patch_content.count(old_declaration), patch_content.count(old_guard))
        new_counts = (patch_content.count(new_declaration), patch_content.count(new_guard))
        if old_counts == (0, 0) and new_counts == (3, 3):
            return patch_content, False
        if old_counts != (3, 3):
            raise RuntimeError(
                "SUSFS 的 ksu_su_compat_enabled 调用边界与已验证版本不匹配；"
                "拒绝继续构建可能存在跨文件类型漂移的内核"
            )

        return (
            patch_content.replace(old_declaration, new_declaration)
            .replace(old_guard, new_guard),
            True,
        )

    def apply_android14_61_sucompat_fix(self):
        if (self.config.android_version, self.config.kernel_version) != ("android14", "6.1"):
            return

        feature_dir = self.work_dir / "KernelSU/kernel/feature"
        sucompat_file = feature_dir / "sucompat.c"
        sucompat_header_file = feature_dir / "sucompat.h"
        if not sucompat_file.is_file() or not sucompat_header_file.is_file():
            raise RuntimeError("找不到 SukiSU sucompat 源文件，无法修复 Android 14/6.1 调用边界")

        content, header, adapted = self._adapt_sukisu_faccessat_for_android14_61(
            sucompat_file.read_text(), sucompat_header_file.read_text()
        )
        if adapted:
            sucompat_file.write_text(content)
            sucompat_header_file.write_text(header)
            logger.info("已修复 SukiSU faccessat 的 Android 14/6.1 struct filename 调用边界")

    def verify_android14_61_sucompat_boundary(self):
        if (self.config.android_version, self.config.kernel_version) != ("android14", "6.1"):
            return

        feature_dir = self.work_dir / "KernelSU/kernel/feature"
        sucompat_content = (feature_dir / "sucompat.c").read_text(errors="replace")
        sucompat_header = (feature_dir / "sucompat.h").read_text(errors="replace")
        kernel_signature = (
            "int ksu_handle_faccessat(int *dfd, struct filename **filename, "
            "int *mode, int *__unused_flags);"
        )
        if kernel_signature not in sucompat_header or not re.search(
            r"int\s+ksu_handle_faccessat\s*\(int \*dfd,\s*struct filename \*\*filename,",
            sucompat_content,
        ):
            raise RuntimeError("SukiSU faccessat 仍未使用 struct filename **，拒绝继续构建")

        for relative_path in ["fs/exec.c", "fs/open.c", "fs/stat.c"]:
            source_path = self.work_dir / "common" / relative_path
            source = source_path.read_text(errors="replace")
            if "extern bool ksu_su_compat_enabled;" not in source:
                raise RuntimeError(f"{relative_path} 未声明 SukiSU bool 兼容开关")
            if "likely(ksu_su_compat_enabled)" not in source:
                raise RuntimeError(f"{relative_path} 未使用 SukiSU bool 兼容开关")
            if "static_branch_likely(&ksu_su_compat_enabled)" in source:
                raise RuntimeError(f"{relative_path} 仍把 bool 当作 static key 使用")

        open_source = (self.work_dir / "common/fs/open.c").read_text(errors="replace")
        if kernel_signature not in open_source:
            raise RuntimeError("fs/open.c 与 SukiSU faccessat 原型不一致")

        logger.info("Android 14/6.1 SukiSU/SUSFS sucompat 调用边界验证通过")

    def _apply_susfs_commit(self):
        if not self.config.susfs_commit or not self.susfs_dir.exists():
            return
        self._chdir(self.susfs_dir)
        if self.config.susfs_commit.startswith("HEAD~"):
            self._run_cmd("git fetch origin", check=False)
            result = self._run_cmd(f"git reset --hard {self.config.susfs_commit}", check=False)
        else:
            self._run_cmd("git fetch origin", check=False)
            result = self._run_cmd(f"git checkout {self.config.susfs_commit}", check=False)
        if result.returncode != 0:
            raise RuntimeError(f"无法检出指定的 SUSFS 版本: {self.config.susfs_commit}")
        if re.fullmatch(r"[0-9a-fA-F]{40}", self.config.susfs_commit):
            head = self._run_cmd("git rev-parse HEAD", capture_output=True, check=False)
            if head.returncode != 0 or head.stdout.strip().lower() != self.config.susfs_commit.lower():
                raise RuntimeError("SUSFS HEAD 与锁定 commit 不一致")
        self._chdir(self.workspace)

    def clone_repositories(self):
        logger.info("=== 开始克隆仓库 ===")
        for name, repo_dir, url, branch in [
            ("SUSFS", self.susfs_dir, SUSFS_REPO_CONFIG['repo_url'], self.config.kernel_branch),
            ("SukiSU Patch", self.sukisu_patch_dir, SUKISU_PATCH_REPO_CONFIG['repo_url'], None),
            ("AnyKernel3", self.anykernel_dir, ANYKERNEL_CONFIG['repo_url'], ANYKERNEL_CONFIG['branch']),
            ("Kernel Patches", self.kernel_patches_dir, KERNEL_PATCHES_CONFIG['repo_url'], None),
        ]:
            if not repo_dir.exists():
                cmd = f"git clone {url}"
                if branch:
                    cmd += f" -b {branch}"
                logger.info(f"克隆 {name}...")
                self._run_cmd(cmd, check=False)
            else:
                logger.info(f"{name} 已存在，跳过")
        self._apply_susfs_commit()
        logger.info("=== 仓库克隆完成 ===")

    def clone_toolchain(self):
        logger.info("=== 克隆工具链 ===")
        if not self.toolchain_dir.exists():
            self._run_cmd(f"git clone {TOOLCHAIN_CONFIG['aosp_mirror']}/kernel/prebuilts/build-tools "
                         f"-b {TOOLCHAIN_CONFIG['build_tools_branch']} --depth 1 {self.toolchain_dir}", check=False)
        if not self.mkbootimg_dir.exists():
            self._run_cmd(f"git clone {TOOLCHAIN_CONFIG['aosp_mirror']}/platform/system/tools/mkbootimg "
                         f"-b {TOOLCHAIN_CONFIG['mkbootimg_branch']} --depth 1 {self.mkbootimg_dir}", check=False)
        self.env["AVBTOOL"] = str(self.toolchain_dir / "linux-x86/bin/avbtool")
        self.env["MKBOOTIMG"] = str(self.mkbootimg_dir / "mkbootimg.py")
        self.env["UNPACK_BOOTIMG"] = str(self.mkbootimg_dir / "unpack_bootimg.py")
        if "BOOT_SIGN_KEY_PATH" in os.environ:
            self.env["BOOT_SIGN_KEY_PATH"] = os.environ["BOOT_SIGN_KEY_PATH"]
        self.shell.env = self.env
        logger.info("=== 工具链准备完成 ===")

    def setup_repo_tool(self):
        logger.info("=== 安装 repo 工具 ===")
        repo_dir = self.workspace / "git-repo"
        repo_dir.mkdir(exist_ok=True)
        repo_path = repo_dir / "repo"
        if not repo_path.exists():
            self._run_cmd(f"curl https://storage.googleapis.com/git-repo-downloads/repo > {repo_path}", check=False)
            self._run_cmd(f"chmod a+rx {repo_path}", check=False)
        self.env["REPO"] = str(repo_path)
        self.shell.env = self.env

    def init_and_sync_kernel(self):
        logger.info("=== 初始化和同步内核源代码 ===")
        self._chdir(self.work_dir)
        formatted_branch = self.config.formatted_branch

        self._run_cmd(f"$REPO init --depth=1 -u https://android.googlesource.com/kernel/manifest "
                     f"-b common-{formatted_branch} --repo-rev=v2.16", check=False)

        remote = subprocess.run(f"git ls-remote https://android.googlesource.com/kernel/common {formatted_branch}",
                               shell=True, capture_output=True, text=True).stdout.strip()
        if "deprecated" in remote:
            manifest_path = self.work_dir / ".repo/manifests/default.xml"
            with open(manifest_path, "r") as f:
                content = f.read()
            content = content.replace(f'"{formatted_branch}"', f'"deprecated/{formatted_branch}"')
            with open(manifest_path, "w") as f:
                f.write(content)

        self.env["REMOTE_BRANCH"] = remote
        logger.info("同步内核源代码...")
        self._run_cmd("$REPO --trace sync -c -j$(nproc --all) --no-tags --fail-fast", check=False)

        common_dir = self.work_dir / "common"
        if not common_dir.exists():
            raise RuntimeError("repo sync 失败，common 目录不存在")
        self._apply_legacy_fixes(remote)
        logger.info("=== 内核源代码同步完成 ===")

    def _apply_legacy_fixes(self, remote_branch: str = ""):
        av, kv = self.config.android_version, self.config.kernel_version
        sub = self.config.get_sub_level_int()
        is_deprecated = "deprecated" in remote_branch

        if is_deprecated and av == "android13" and kv == "5.15" and sub and sub < 123:
            common_dir = self.work_dir / "common"
            self._chdir(common_dir)
            self._run_cmd(f"curl -LSs {LEGACY_FIXES['android13-5.15-below-123']['url']} -o fix.patch && patch -p1 < fix.patch", check=False)
            self._chdir(self.work_dir)

        if av == "android12" and kv == "5.10" and sub and sub < 136:
            common_dir = self.work_dir / "common"
            self._chdir(common_dir)
            self._run_cmd(f"curl -LSs {LEGACY_FIXES['android12-5.10-below-136']['url']} | patch -p1", check=False)
            self._chdir(self.work_dir)

    def add_kernel_supatch(self):
        if not self.config.support_op8e:
            return
        logger.info("=== 添加 OnePlus 8E 支持补丁 ===")
        drivers_dir = self.work_dir / "common/drivers"
        if not drivers_dir.exists():
            return
        self._chdir(drivers_dir)
        self._run_cmd(f"curl -LSs {OP8E_PATCH_URL} -o hmbird_patch.c", check=False)
        if (drivers_dir / "hmbird_patch.c").exists():
            with open(drivers_dir / "Makefile", "a") as f:
                f.write("obj-y += hmbird_patch.o\n")

    def add_kernelsu(self):
        logger.info("=== 添加 KernelSU ===")
        self._chdir(self.work_dir)
        setup_url = (f"https://raw.githubusercontent.com/SukiSU-Ultra/SukiSU-Ultra/{self.config.kernelsu_commit}/kernel/setup.sh"
                    if self.config.kernelsu_commit else KSU_REPO_CONFIG["setup_script"])
        self._run_cmd(f"curl -LSs {setup_url} | bash -s builtin", check=False)
        if self.config.kernelsu_commit:
            ksu_dir = self.work_dir / "KernelSU"
            if ksu_dir.exists():
                self._chdir(ksu_dir)
                result = self._run_cmd(f"git checkout {self.config.kernelsu_commit}", check=False)
                if result.returncode != 0:
                    raise RuntimeError(
                        f"无法检出指定的 SukiSU 版本: {self.config.kernelsu_commit}"
                    )
                head = self._run_cmd("git rev-parse HEAD", capture_output=True, check=False)
                if (
                    re.fullmatch(r"[0-9a-fA-F]{40}", self.config.kernelsu_commit)
                    and (head.returncode != 0
                         or head.stdout.strip().lower() != self.config.kernelsu_commit.lower())
                ):
                    raise RuntimeError("SukiSU HEAD 与锁定 commit 不一致")
                self._chdir(self.work_dir)

    def add_bbg(self):
        if not self.config.use_bbg:
            return
        logger.info("=== 添加 Baseband-guard ===")
        common_dir = self.work_dir / "common"
        if not common_dir.exists():
            raise RuntimeError(f"找不到 Baseband-guard 目标目录: {common_dir}")
        self._chdir(common_dir)
        result = self._run_cmd(
            f"curl --fail --location --silent --show-error "
            f"{shlex.quote(BBG_CONFIG['setup_script'])} | bash",
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError("Baseband-guard 安装脚本执行失败")

        bbg_dir = common_dir / "Baseband-guard"
        bbg_link = common_dir / "security/baseband-guard"
        if not bbg_dir.is_dir() or not bbg_link.is_symlink():
            raise RuntimeError("Baseband-guard 安装结果不完整")

        config_file = common_dir / "arch/arm64/configs/gki_defconfig"
        if not config_file.exists():
            raise RuntimeError(f"找不到 Baseband-guard defconfig: {config_file}")
        with open(config_file, "a") as f:
            f.write("CONFIG_BBG=y\n")

        kconfig_file = common_dir / "security/Kconfig"
        if not kconfig_file.exists():
            raise RuntimeError(f"找不到 Baseband-guard Kconfig: {kconfig_file}")
        with open(kconfig_file, "r") as f:
            content = f.read()

        lsm_section_match = re.search(
            r'^config LSM\n.*?(?=^config\s|\Z)',
            content,
            flags=re.MULTILINE | re.DOTALL,
        )
        if not lsm_section_match:
            raise RuntimeError("无法定位 Baseband-guard 所需的 config LSM")

        lsm_section = lsm_section_match.group(0)
        updated_section, replacements = re.subn(
            r'^(\s*default\s+")(?=[^"\n]*selinux)(?![^"\n]*baseband_guard)'
            r'([^"\n]*)(".*)$',
            lambda match: (
                match.group(1)
                + match.group(2).replace("selinux", "selinux,baseband_guard", 1)
                + match.group(3)
            ),
            lsm_section,
            flags=re.MULTILINE,
        )
        if replacements == 0 and "baseband_guard" not in lsm_section:
            raise RuntimeError("无法把 baseband_guard 加入 CONFIG_LSM 默认值")

        content = (
            content[:lsm_section_match.start()]
            + updated_section
            + content[lsm_section_match.end():]
        )
        with open(kconfig_file, "w") as f:
            f.write(content)

    def apply_susfs_patches(self):
        logger.info("=== 应用 SUSFS 补丁 ===")
        self._chdir(self.work_dir)
        common_dir = self.work_dir / "common"
        susfs_patch = self.susfs_dir / "kernel_patches" / self.config.get_susfs_patch_filename()
        if not susfs_patch.exists():
            raise RuntimeError(f"找不到 SUSFS 补丁: {susfs_patch}")

        patch_file = common_dir / self.config.get_susfs_patch_filename()
        shutil.copy2(susfs_patch, patch_file)

        for src, dst in [
            (self.susfs_dir / "kernel_patches/fs", common_dir / "fs/"),
            (self.susfs_dir / "kernel_patches/include/linux", common_dir / "include/linux/"),
        ]:
            if not src.exists():
                raise RuntimeError(f"找不到 SUSFS 源文件目录: {src}")
            shutil.copytree(src, dst, dirs_exist_ok=True)

        namespace_file = common_dir / "fs/namespace.c"
        patch_content = patch_file.read_text()
        namespace_content = namespace_file.read_text(errors="replace")
        patch_content, adapted = self._adapt_susfs_patch_for_android_trace_hook(
            patch_content, namespace_content
        )
        if adapted:
            logger.info("已刷新 SUSFS namespace.c 补丁上下文以兼容 Android trace hook")
            patch_file.write_text(patch_content)

        if (self.config.android_version, self.config.kernel_version) == ("android14", "6.1"):
            patch_content, adapted = self._adapt_susfs_patch_for_sukisu_bool_feature(
                patch_file.read_text()
            )
            if adapted:
                logger.info("已对齐 SUSFS 与 SukiSU 的 bool sucompat 功能开关")
                patch_file.write_text(patch_content)

        self._apply_patch_strict(patch_file, common_dir, "SUSFS")
        self._chdir(self.work_dir)

    def apply_sukisu_patches(self):
        logger.info("=== 应用 SukiSU 补丁 ===")
        common_dir = self.work_dir / "common"
        self._chdir(common_dir)
        hooks_patch = self.sukisu_patch_dir / "69_hide_stuff.patch"
        if self.config.android_version == "android14" and self.config.kernel_version == "6.1":
            logger.warning(
                "跳过 69_hide_stuff.patch：它使用旧版 SUSFS task_mmu 接口，"
                "无法安全应用到 Android 14/6.1 与当前 SUSFS"
            )
            return
        if not hooks_patch.exists():
            raise RuntimeError(f"找不到 SukiSU 补丁: {hooks_patch}")
        self._apply_patch_strict(hooks_patch, common_dir, "SukiSU 69_hide_stuff")

    def apply_zram_patches(self):
        if not self.config.use_zram:
            return
        logger.info("=== 应用 ZRAM (LZ4KD) 补丁 ===")
        common_dir = self.work_dir / "common"
        self._chdir(common_dir)
        for src in [
            (self.sukisu_patch_dir / "other/zram/lz4k/include/linux", "include/linux/"),
            (self.sukisu_patch_dir / "other/zram/lz4k/lib", "lib/"),
            (self.sukisu_patch_dir / "other/zram/lz4k/crypto", "crypto/"),
            (self.sukisu_patch_dir / "other/zram/lz4k_oplus", "lib/"),
        ]:
            if not src[0].exists():
                raise RuntimeError(f"找不到 ZRAM 源文件目录: {src[0]}")
            shutil.copytree(src[0], common_dir / src[1], dirs_exist_ok=True)

        zram_patch_dir = self.sukisu_patch_dir / f"other/zram/zram_patch/{self.config.kernel_version}"
        for patch in ["lz4kd.patch", "lz4k_oplus.patch"]:
            p = zram_patch_dir / patch
            if not p.exists():
                raise RuntimeError(f"找不到 ZRAM 补丁: {p}")
            self._apply_patch_strict(p, common_dir, f"ZRAM {patch}")

    def apply_task_mmu_fixes(self):
        logger.info("=== 应用 task_mmu.c 修复 ===")
        self._chdir(self.work_dir / "common")
        task_mmu = Path("fs/proc/task_mmu.c")
        if not task_mmu.exists():
            return

        fb = f"{self.config.android_version}-{self.config.kernel_version}"
        with open(task_mmu, "r") as f:
            content = f.read()

        if fb == "android15-6.6" and "unsigned int nr_subpages" not in content:
            self._fix_base_c_header()
        elif fb == "android14-6.1" and "if (!vma_pages(vma))" not in content:
            self._fix_base_c_header()
            if "goto show_pad;" in content:
                content = content.replace("goto show_pad;", "return 0;")
                with open(task_mmu, "w") as f:
                    f.write(content)
        elif fb in ["android12-5.10", "android13-5.10", "android13-5.15"] and "if (!vma_pages(vma))" not in content:
            if "goto show_pad;" in content:
                content = content.replace("goto show_pad;", "return 0;")
                with open(task_mmu, "w") as f:
                    f.write(content)

    def _fix_base_c_header(self):
        base_c = self.work_dir / "common/fs/proc/base.c"
        if not base_c.exists():
            return
        with open(base_c, "r") as f:
            content = f.read()
        if "#include <linux/dma-buf.h>" not in content:
            content = content.replace("#include <linux/cpufreq_times.h>",
                                    "#include <linux/cpufreq_times.h>\n#include <linux/dma-buf.h>")
            with open(base_c, "w") as f:
                f.write(content)

    def configure_kernel(self):
        logger.info("=== 配置内核 ===")
        self._chdir(self.work_dir)
        config_file = self.work_dir / "common/arch/arm64/configs/gki_defconfig"
        if not config_file.exists():
            logger.warning(f"配置文件不存在: {config_file}")
            return

        with open(config_file, "a") as f:
            f.write(self.KERNEL_CONFIG_TEMPLATE)
            if self.config.kernel_version != "6.6":
                f.write("CONFIG_KSU_SUSFS_SUS_PATH=y\n")
            else:
                f.write("CONFIG_KSU_SUSFS_SUS_PATH=n\n")

        self._force_disable_kpm(config_file)

        if self.config.use_zram:
            self._configure_zram()
            self._configure_bazel()

        if self.config.set_default_bbr:
            with open(config_file, "a") as f:
                f.write("CONFIG_DEFAULT_BBR=y\n")

        build_config = self.work_dir / "common/build.config.gki"
        if build_config.exists():
            with open(build_config, "r") as f:
                content = f.read()
            content = content.replace("check_defconfig", "")
            with open(build_config, "w") as f:
                f.write(content)

    @staticmethod
    def _force_disable_kpm(config_file: Path):
        """Make the no-KPM branch invariant explicit and remove stale values."""
        if not config_file.exists():
            raise RuntimeError(f"找不到 no-KPM defconfig: {config_file}")

        lines = config_file.read_text().splitlines()
        filtered = [
            line for line in lines
            if not re.match(r"^(?:CONFIG_KPM=|# CONFIG_KPM is not set$)", line.strip())
        ]
        filtered.append("# CONFIG_KPM is not set")
        config_file.write_text("\n".join(filtered) + "\n")
        logger.info("强制禁用 KPM: # CONFIG_KPM is not set")

    def _configure_zram(self):
        config_file = self.work_dir / "common/arch/arm64/configs/gki_defconfig"
        with open(config_file, "r") as f:
            content = f.read()
        kv = self.config.kernel_version
        if kv == "5.10":
            with open(config_file, "a") as f:
                f.write(self.ZRAM_CONFIG_5_10)
        else:
            content = content.replace("CONFIG_ZRAM=m", "CONFIG_ZRAM=y")
            with open(config_file, "w") as f:
                f.write(content)
            with open(config_file, "a") as f:
                f.write("CONFIG_ZSMALLOC=y\n")
        with open(config_file, "a") as f:
            f.write(self.ZRAM_CONFIG_COMMON)

    def _configure_bazel(self):
        modules_bzl = self.work_dir / "common/modules.bzl"
        if modules_bzl.exists():
            with open(modules_bzl, "r") as f:
                content = f.read()
            modified = False
            for old in ['"drivers/block/zram/zram.ko",\n', '"drivers/block/zram/zram.ko",',
                       '"mm/zsmalloc.ko",\n', '"mm/zsmalloc.ko",']:
                if old in content:
                    content = content.replace(old, '')
                    modified = True
            if modified:
                with open(modules_bzl, "w") as f:
                    f.write(content)
        config_file = self.work_dir / "common/arch/arm64/configs/gki_defconfig"
        with open(config_file, "a") as f:
            f.write("CONFIG_MODULE_SIG_FORCE=n\n")

    def configure_kernel_name(self):
        logger.info("=== 配置内核名称 ===")
        self._chdir(self.work_dir)
        MAX_CUSTOM_LEN = 48
        safe_custom_version = ""
        if self.config.custom_version:
            safe_custom_version = self.config.custom_version.rstrip('-')[:MAX_CUSTOM_LEN]

        setlocalversion = self.work_dir / "common/scripts/setlocalversion"
        if setlocalversion.exists():
            with open(setlocalversion, "r") as f:
                content = f.read()
            if safe_custom_version:
                lines = content.split('\n')
                for i, line in enumerate(lines):
                    if 'echo "$res"' in line and not line.strip().startswith('#'):
                        lines[i] = f'\techo "{safe_custom_version}$res"'
                        break
                with open(setlocalversion, "w") as f:
                    f.write('\n'.join(lines))
            if "-dirty" in content:
                content = content.replace("-dirty", "")
                with open(setlocalversion, "w") as f:
                    f.write(content)

        import datetime
        current_time = datetime.datetime.utcnow().strftime("%a %b %d %H:%M:%S UTC %Y")
        mkcompile_h = self.work_dir / "common/scripts/mkcompile_h"
        if mkcompile_h.exists():
            with open(mkcompile_h, "r") as f:
                content = f.read()
            content = content.replace('UTS_VERSION="$(echo $UTS_VERSION $CONFIG_FLAGS $TIMESTAMP | cut -b -$UTS_LEN)"',
                                    f'UTS_VERSION="#1 SMP PREEMPT {current_time}"')
            with open(mkcompile_h, "w") as f:
                f.write(content)

        if self.config.kernel_version in ["6.1", "6.6"]:
            init_makefile = self.work_dir / "common/init/Makefile"
            if init_makefile.exists():
                with open(init_makefile, "r") as f:
                    content = f.read()
                content = content.replace('$(preempt-flag-y) "$(build-timestamp)"', f'$(preempt-flag-y) "{current_time}"')
                with open(init_makefile, "w") as f:
                    f.write(content)

        if not (self.work_dir / "build/build.sh").exists():
            bazel_build = self.work_dir / "common/BUILD.bazel"
            if bazel_build.exists():
                with open(bazel_build, "r") as f:
                    content = f.read()
                lines = [l for l in content.split('\n') if '"protected_exports_list"' not in l or 'android/abi_gki_protected_exports_aarch64' not in l]
                with open(bazel_build, "w") as f:
                    f.write('\n'.join(lines))

            abi_path = self.work_dir / "common/android/abi_gki_protected_exports_aarch64"
            if abi_path.exists():
                import shutil
                try:
                    if abi_path.is_dir():
                        shutil.rmtree(abi_path)
                    else:
                        abi_path.unlink()
                except Exception:
                    pass

            stamp_bzl = self.work_dir / "build/kernel/kleaf/impl/stamp.bzl"
            if stamp_bzl.exists():
                with open(stamp_bzl, "r") as f:
                    content = f.read()
                content = content.replace("-maybe-dirty", "")
                with open(stamp_bzl, "w") as f:
                    f.write(content)

            if self.config.custom_version:
                config_file = self.work_dir / "common/arch/arm64/configs/gki_defconfig"
                if config_file.exists():
                    with open(config_file, "r") as f:
                        content = f.read()
                    content = re.sub(r'^CONFIG_LOCALVERSION=".*"$', f'CONFIG_LOCALVERSION="{self.config.custom_version}"', content, flags=re.MULTILINE)
                    with open(config_file, "w") as f:
                        f.write(content)
                else:
                    logger.warning(f"配置文件不存在，跳过 custom_version 设置: {config_file}")

    def show_kernel_config(self):
        logger.info("=== 显示内核配置列表 ===")
        self._chdir(self.work_dir)
        config_file = self.work_dir / "common/arch/arm64/configs/gki_defconfig"
        
        if not config_file.exists():
            logger.warning(f"配置文件不存在: {config_file}")
            return
        
        with open(config_file, "r") as f:
            lines = f.readlines()
        
        stripped_lines = [line.strip() for line in lines]
        config_lines = [line for line in stripped_lines if line.startswith("CONFIG_")]
        
        key_configs = {
            "CONFIG_KSU": "KernelSU",
            "CONFIG_KPM": "KPM",
            "CONFIG_KSU_SUSFS": "SUSFS",
            "CONFIG_BBG": "Baseband-guard",
            "CONFIG_BBR": "BBR",
            "CONFIG_ZRAM": "ZRAM",
        }
        
        logger.info("关键配置状态:")
        for prefix, name in key_configs.items():
            # Match prefix= followed by y/m (enabled) vs n (disabled/not set)
            enabled = [c for c in config_lines
                       if c.startswith(prefix + "=") and c.split("=", 1)[1].strip() in ("y", "m")]
            present = [c for c in config_lines if c.startswith(prefix + "=")]
            explicitly_disabled = f"# {prefix} is not set" in stripped_lines
            if enabled:
                status = "已启用"
            elif present or explicitly_disabled:
                status = "已禁用"
            else:
                status = "未配置"
            logger.info(f"  [{status}] {name}")
            if enabled:
                for f in sorted(enabled):
                    logger.info(f"      -> {f}")
            elif present:
                for f in sorted(present):
                    logger.info(f"      -> {f}")
        
        # 显示 ZRAM 相关配置
        if self.config.use_zram:
            zram_configs = [c for c in config_lines if any(x in c for x in ["ZRAM", "ZSMALLOC", "LZ4", "LZ4KD", "CRYPTO_LZ4", "MODULE_SIG"])]
            if zram_configs:
                logger.info("ZRAM 相关配置:")
                for zc in sorted(zram_configs):
                    logger.info(f"  -> {zc}")
        
        logger.info("-" * 60)

    def build_kernel(self) -> bool:
        logger.info("=== 开始编译内核 ===")
        self._chdir(self.work_dir)

        build_config = self.work_dir / "common/build.config.gki.aarch64"
        if build_config.exists():
            with open(build_config, "r") as f:
                content = f.read()
            content = content.replace("BUILD_SYSTEM_DLKM=1", "BUILD_SYSTEM_DLKM=0")
            lines = [l for l in content.split('\n') if 'MODULES_ORDER=android/gki_aarch64_modules' not in l and 'KMI_SYMBOL_LIST_STRICT_MODE' not in l]
            with open(build_config, "w") as f:
                f.write('\n'.join(lines))

        try:
            if (self.work_dir / "build/build.sh").exists():
                logger.info("使用旧版构建方式...")
                result = self._run_cmd("LTO=thin BUILD_CONFIG=common/build.config.gki.aarch64 build/build.sh CC=\"/usr/bin/ccache clang\"", check=False)
            else:
                logger.info("使用 Bazel 构建方式...")
                # For Android 13+, explicitly build both the kernel and GKI artifacts
                # kernel_aarch64_dist depends on kernel_aarch64_gki_artifacts, so building
                # the dist target should build artifacts too, but we make it explicit here
                # to ensure boot images are generated.
                targets = "//common:kernel_aarch64_dist //common:kernel_aarch64_gki_artifacts"
                result = self._run_cmd(
                    f"tools/bazel build --disk_cache=/home/runner/.cache/bazel "
                    f"--config=fast --lto=thin {targets}",
                    check=False
                )

            if result.returncode == 0:
                logger.info("=== 内核编译成功 ===")
                return True
            logger.error(f"内核编译失败: {result.stderr if result.stderr else 'Unknown error'}")
            return False
        except Exception as e:
            logger.error(f"编译过程出错: {e}")
            return False

    def verify_no_kpm_configuration(self) -> list[str]:
        """Fail closed if any source or generated config enables KPM."""
        defconfig = self.work_dir / "common/arch/arm64/configs/gki_defconfig"
        candidates = [defconfig, self.work_dir / "common/.config"]
        for output_root in [
            self.work_dir / "out",
            self.work_dir / "bazel-bin",
            self.work_dir / "bazel-out",
        ]:
            if output_root.exists():
                candidates.extend(output_root.rglob(".config"))

        checked = []
        for config_path in dict.fromkeys(candidates):
            if not config_path.is_file():
                continue
            content = config_path.read_text(errors="replace")
            if re.search(r"^CONFIG_KPM=(?:y|m)\s*$", content, flags=re.MULTILINE):
                raise RuntimeError(f"no-KPM invariant violated by {config_path}")
            try:
                checked.append(str(config_path.relative_to(self.work_dir)))
            except ValueError:
                checked.append(str(config_path))

        if str(defconfig.relative_to(self.work_dir)) not in checked:
            raise RuntimeError("无法验证 no-KPM defconfig")

        for output_root in [
            self.work_dir / f"out/{self.config.android_version}-{self.config.kernel_version}/dist",
            self.work_dir / "bazel-bin/common/kernel_aarch64",
        ]:
            for forbidden_name in ["kpm_patcher", "oImage", "Image.lz4.kpm", "kpm_build_manifest.json"]:
                if (output_root / forbidden_name).exists():
                    raise RuntimeError(
                        f"no-KPM 构建目录包含禁止的 KPM 产物: {output_root / forbidden_name}"
                    )

        logger.info("no-KPM 配置验证通过: %s", ", ".join(checked))
        return checked

    @staticmethod
    def _git_provenance(path: Path) -> Optional[dict]:
        if not path.exists():
            return None

        commit_result = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        if commit_result.returncode != 0:
            return None

        remote_result = subprocess.run(
            ["git", "-C", str(path), "config", "--get", "remote.origin.url"],
            capture_output=True,
            text=True,
            check=False,
        )
        return {
            "commit": commit_result.stdout.strip(),
            "remote": remote_result.stdout.strip() or None,
        }

    def _collect_source_provenance(self) -> dict:
        builder_repo = Path(__file__).resolve().parents[3]
        return {
            "builder": self._git_provenance(builder_repo),
            "android_common": self._git_provenance(self.work_dir / "common"),
            "sukisu_ultra": self._git_provenance(self.work_dir / "KernelSU"),
            "susfs": self._git_provenance(self.susfs_dir),
            "sukisu_patch": self._git_provenance(self.sukisu_patch_dir),
            "anykernel3": self._git_provenance(self.anykernel_dir),
            "kernel_patches": self._git_provenance(self.kernel_patches_dir),
            "build_tools": self._git_provenance(self.toolchain_dir),
            "mkbootimg": self._git_provenance(self.mkbootimg_dir),
        }

    def stage_final_artifacts(self, artifacts: list[str], checked_configs: list[str]) -> list[str]:
        """Publish only explicitly returned, no-KPM-labelled build products."""
        if self.final_artifacts_dir.exists():
            shutil.rmtree(self.final_artifacts_dir)
        self.final_artifacts_dir.mkdir(parents=True)

        staged = []
        seen_names = set()
        for artifact in artifacts:
            source = Path(artifact)
            if not source.is_file() or source.stat().st_size == 0:
                raise RuntimeError(f"最终产物不存在或为空: {source}")
            if source.suffix.lower() in {".img", ".zip"} and "-nokpm" not in source.name.lower():
                raise RuntimeError(f"拒绝发布未标记的 no-KPM 产物: {source.name}")
            if source.name in seen_names:
                raise RuntimeError(f"最终产物文件名冲突: {source.name}")
            seen_names.add(source.name)
            destination = self.final_artifacts_dir / source.name
            shutil.copy2(source, destination)
            staged.append(destination)

        artifact_metadata = {
            path.name: {
                "sha256": self._sha256_file(path),
                "size": path.stat().st_size,
            }
            for path in staged
        }
        prefix = (
            f"{self.config.android_version}-{self.config.kernel_version}."
            f"{self.config.sub_level}-{self.config.os_patch_level}-{BUILD_FLAVOR}"
        )
        manifest_path = self.final_artifacts_dir / f"{prefix}-build-manifest.json"
        manifest = {
            "manifest_version": 2,
            "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "build_flavor": BUILD_FLAVOR,
            "configuration": self.config.to_dict(),
            "no_kpm_invariant": {
                "config_kpm_enabled": False,
                "post_link_patcher_present": False,
                "checked_config_files": checked_configs,
            },
            "sucompat_boundary": {
                "android14_6_1_struct_filename_abi_verified": (
                    (self.config.android_version, self.config.kernel_version)
                    == ("android14", "6.1")
                ),
                "sukisu_feature_switch_type": "bool",
            },
            "boot_image_policy": {
                "android13_plus": {
                    "source": "AOSP build/Kleaf dist output",
                    "manual_repacking_allowed": False,
                    "kernel_payload_sha256_verified": True,
                },
            },
            "source_provenance": self._collect_source_provenance(),
            "artifacts": artifact_metadata,
            "runtime_validation": {
                "fastboot_boot_tested": False,
                "note": "Build-time checks passed; real-device fastboot boot is still required.",
            },
        }
        manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
        staged.append(manifest_path)

        checksums_path = self.final_artifacts_dir / f"{prefix}-SHA256SUMS.txt"
        checksum_lines = [f"{self._sha256_file(path)}  {path.name}" for path in staged]
        checksums_path.write_text("\n".join(checksum_lines) + "\n")
        staged.append(checksums_path)

        logger.info("最终 no-KPM 产物目录: %s", self.final_artifacts_dir)
        return [str(path) for path in staged]

    def _locate_kleaf_boot_images(self, kernel_source: Path) -> Path:
        """
        Locate Kleaf-generated boot images for Android 13+.

        Kleaf's define_common_kernels creates a gki_artifacts rule that outputs boot images.
        For android14-6.1, these appear at:
          bazel-bin/common/kernel_aarch64_gki_artifacts/boot.img
          bazel-bin/common/kernel_aarch64_gki_artifacts/boot-lz4.img
          bazel-bin/common/kernel_aarch64_gki_artifacts/boot-gz.img

        The kernel_aarch64_dist target is a copy_to_dist_dir executable that requires
        'bazel run //common:kernel_aarch64_dist -- --dist_dir=<path>' to materialize
        artifacts. A plain 'bazel build' of that target does NOT populate the dist directory.

        This method tries multiple discovery strategies and fails with diagnostic information.
        """
        candidates = [
            # Primary: Direct gki_artifacts output (Kleaf rule-defined location)
            self.work_dir / "bazel-bin/common/kernel_aarch64_gki_artifacts",
            # Secondary: Executed dist directory (only exists if 'bazel run' was used)
            self.work_dir / "out/kernel_aarch64/dist",
            # Tertiary: Dist target marker (not expected to contain boot images)
            self.work_dir / "bazel-bin/common/kernel_aarch64_dist",
        ]

        logger.info("Kleaf 启动镜像定位诊断:")
        logger.info("  内核镜像源: %s (存在: %s)", kernel_source, kernel_source.exists())

        found_boot_images = []
        for candidate in candidates:
            exists = candidate.exists()
            logger.info("  候选路径: %s", candidate.relative_to(self.work_dir))
            logger.info("    存在: %s", "是" if exists else "否")

            if exists and candidate.is_dir():
                contents = list(candidate.iterdir())
                boot_imgs = [f.name for f in contents if f.name.startswith("boot") and f.suffix == ".img"]
                logger.info("    包含 %d 个文件, %d 个 boot*.img", len(contents), len(boot_imgs))
                if boot_imgs:
                    logger.info("    发现启动镜像: %s", ", ".join(boot_imgs))
                    for img_name in boot_imgs:
                        img_path = candidate / img_name
                        found_boot_images.append({
                            "path": img_path,
                            "name": img_name,
                            "size": img_path.stat().st_size,
                        })

                    # Use the first candidate that contains boot images
                    logger.info("  ✓ 使用: %s", candidate.relative_to(self.work_dir))
                    return candidate

        # No boot images found in any candidate location
        logger.error("=" * 70)
        logger.error("AOSP/Kleaf 构建未产生可识别的 boot 镜像")
        logger.error("=" * 70)
        logger.error("")
        logger.error("已检查的候选位置:")
        for candidate in candidates:
            logger.error("  - %s", candidate.relative_to(self.work_dir))
        logger.error("")
        logger.error("可能原因:")
        logger.error("  1. Bazel 构建命令不完整")
        logger.error("     当前使用: tools/bazel build //common:kernel_aarch64_dist")
        logger.error("     可能需要: tools/bazel run //common:kernel_aarch64_dist -- --dist_dir=<path>")
        logger.error("")
        logger.error("  2. GKI artifacts 目标未被构建")
        logger.error("     尝试显式构建: tools/bazel build //common:kernel_aarch64_gki_artifacts")
        logger.error("")
        logger.error("  3. Kleaf 规则定义与预期不符")
        logger.error("     请检查 common/BUILD.bazel 中的 define_common_kernels 配置")
        logger.error("")
        logger.error("诊断建议:")
        logger.error("  运行以下命令生成完整诊断报告:")
        logger.error("  cd %s && python3 %s %s",
                    self.work_dir.parent,
                    Path(__file__).parent / "diagnose_kleaf_outputs.py",
                    self.work_dir)
        logger.error("")

        if found_boot_images:
            logger.error("发现的 boot 镜像 (在非预期位置):")
            for img in found_boot_images:
                logger.error("  %s: %s 字节", img["name"], img["size"])
                logger.error("    -> %s", img["path"])
            logger.error("")
            logger.error("如果这些镜像位置正确，请更新 kernel_builder.py 的候选路径列表")

        raise RuntimeError(
            "AOSP 构建输出中没有可识别的 boot 镜像；"
            "参考上述诊断信息排查 Kleaf/Bazel 输出语义"
        )

    def verify_lz4_matches_image(self, image_source: Path):
        """Ensure the compressed kernel is derived from the same raw Image."""
        image = image_source / "Image"
        image_lz4 = image_source / "Image.lz4"
        if not image_lz4.exists():
            return
        if not image.exists():
            raise RuntimeError(f"存在 Image.lz4 但缺少 Image: {image_source}")

        verify_path = self.work_dir / ".Image.lz4.no-kpm.verify"
        verify_path.unlink(missing_ok=True)
        result = self._run_cmd(
            f"lz4 --decompress --force {shlex.quote(str(image_lz4))} "
            f"{shlex.quote(str(verify_path))}",
            check=False,
        )
        try:
            if result.returncode != 0 or not verify_path.is_file():
                raise RuntimeError("无法解压验证 Image.lz4")
            if self._sha256_file(verify_path) != self._sha256_file(image):
                raise RuntimeError("Image.lz4 与同次构建的 Image 内容不一致")
        finally:
            verify_path.unlink(missing_ok=True)
        logger.info("Image.lz4 与 Image 往返校验通过")

    def prepare_boot_images(self) -> list:
        logger.info("=== 准备启动镜像 ===")
        self._chdir(self.work_dir)
        bootimgs_dir = self.work_dir / "bootimgs"
        bootimgs_dir.mkdir(exist_ok=True)
        artifacts = []

        if self.config.android_version in ["android12", "android13"]:
            image_source = self.work_dir / f"out/{self.config.android_version}-{self.config.kernel_version}/dist"
            boot_source = image_source
        else:
            image_source = self.work_dir / "bazel-bin/common/kernel_aarch64"
            boot_source = self._locate_kleaf_boot_images(image_source)

        self.verify_lz4_matches_image(image_source)

        for image_name in ["Image", "Image.lz4"]:
            src = image_source / image_name
            if src.exists():
                self._run_cmd(f"cp {src} {bootimgs_dir}/ && cp {src} {self.work_dir}/", check=False)

        if (self.work_dir / "Image").exists():
            self._run_cmd("gzip -n -k -f -9 Image", check=False)

        if self.config.android_version == "android12":
            self._prepare_android12_boot_images(bootimgs_dir, artifacts)
        else:
            self._stage_aosp_boot_images(boot_source, image_source, artifacts)
        return artifacts

    def _prepare_android12_boot_images(self, bootimgs_dir: Path, artifacts: list):
        self._chdir(bootimgs_dir)
        gki_url = f"https://dl.google.com/android/gki/gki-certified-boot-android12-5.10-{self.config.os_patch_level}_{self.config.revision}.zip"
        fallback_url = "https://dl.google.com/android/gki/gki-certified-boot-android12-5.10-2023-01_r1.zip"
        result = subprocess.run(f"curl -sL -w '%{{http_code}}' {gki_url} -o /dev/null", shell=True, capture_output=True, text=True)
        url = gki_url if "200" in result.stdout else fallback_url
        self._run_cmd(f"curl -Lo gki-kernel.zip {url} && unzip -o gki-kernel.zip && rm gki-kernel.zip", check=False)
        boot_img_path = bootimgs_dir / "boot-5.10.img"
        if boot_img_path.exists():
            self._run_cmd(f"$UNPACK_BOOTIMG --boot_img={boot_img_path}", check=False)
        self._create_boot_image_variants(bootimgs_dir, artifacts, has_ramdisk=True)

    def _verify_boot_image_kernel(self, boot_image: Path, kernel_image: Path):
        """Verify that an AOSP-produced boot image contains this build's kernel."""
        verify_dir = self.work_dir / f".verify-{boot_image.stem}"
        if verify_dir.exists():
            shutil.rmtree(verify_dir)
        verify_dir.mkdir(parents=True)

        result = self._run_cmd(
            f"$UNPACK_BOOTIMG --boot_img={shlex.quote(str(boot_image))} "
            f"--out={shlex.quote(str(verify_dir))}",
            check=False,
        )
        try:
            unpacked_kernel = verify_dir / "kernel"
            if result.returncode != 0 or not unpacked_kernel.is_file():
                raise RuntimeError(f"无法解包验证 AOSP 启动镜像: {boot_image}")
            if self._sha256_file(unpacked_kernel) != self._sha256_file(kernel_image):
                raise RuntimeError(
                    f"AOSP 启动镜像中的 kernel 与同次构建产物不一致: {boot_image.name}"
                )
        finally:
            shutil.rmtree(verify_dir, ignore_errors=True)

        logger.info("AOSP 启动镜像 payload 校验通过: %s", boot_image.name)

    def _stage_aosp_boot_images(self, boot_source: Path, kernel_source: Path,
                                artifacts: list):
        """Publish Kleaf/build dist boot images without rebuilding their AVB metadata."""
        mappings = [
            ("boot.img", "Image"),
            ("boot-gz.img", "Image.gz"),
            ("boot-lz4.img", "Image.lz4"),
        ]
        staged_names = set()

        for boot_name, kernel_name in mappings:
            boot_image = boot_source / boot_name
            kernel_image = kernel_source / kernel_name
            if not boot_image.exists():
                continue
            if not kernel_image.exists():
                raise RuntimeError(
                    f"存在 AOSP {boot_name} 但缺少对应的 {kernel_name}: {kernel_source}"
                )

            self._verify_boot_image_kernel(boot_image, kernel_image)
            base, ext = boot_name.rsplit(".", 1)
            labeled_output = f"{base}-nokpm.{ext}"
            dest = self.work_dir / (
                f"{self.config.android_version}-{self.config.kernel_version}"
                f".{self.config.sub_level}-{self.config.os_patch_level}-{labeled_output}"
            )
            shutil.copy2(boot_image, dest)
            artifacts.append(str(dest))
            staged_names.add(boot_name)

        if (kernel_source / "Image.lz4").exists() and "boot-lz4.img" not in staged_names:
            raise RuntimeError(
                f"AOSP dist 输出 {boot_source} 未产生 boot-lz4.img；"
                "拒绝用 mkbootimg 手工重建，"
                "以免丢失 GKI 专用分区大小或 AVB security-patch 属性"
            )
        if not staged_names:
            raise RuntimeError(
                f"AOSP 构建输出中没有可发布的 boot 镜像: {boot_source}"
            )

        logger.info("仅发布 AOSP 构建系统原生 boot 镜像: %s", sorted(staged_names))

    def _create_boot_image_variants(self, bootimgs_dir: Path, artifacts: list, has_ramdisk: bool = False):
        self._chdir(bootimgs_dir)
        if (bootimgs_dir / "Image").exists():
            self._run_cmd("gzip -n -k -f -9 Image", check=False)

        for kernel_file, output_file in [("Image", "boot.img"), ("Image.gz", "boot-gz.img"), ("Image.lz4", "boot-lz4.img")]:
            kernel_path = bootimgs_dir / kernel_file
            if not kernel_path.exists():
                continue
            cmd = f"$MKBOOTIMG --header_version 4 --kernel {kernel_file} --output {output_file}"
            if has_ramdisk:
                cmd += f" --ramdisk out/ramdisk --os_version 12.0.0 --os_patch_level {self.config.os_patch_level}"
            result = self._run_cmd(cmd, check=False)
            if result.returncode != 0 or not (bootimgs_dir / output_file).exists():
                raise RuntimeError(f"生成 {output_file} 失败")

            key_path = self.env.get("BOOT_SIGN_KEY_PATH")
            avb_cmd = (
                f"$AVBTOOL add_hash_footer --partition_name boot "
                f"--partition_size $((64 * 1024 * 1024)) --image {output_file}"
            )
            if key_path and Path(key_path).is_file() and Path(key_path).stat().st_size > 0:
                avb_cmd += (
                    f" --algorithm SHA256_RSA2048"
                    f" --key {shlex.quote(key_path)}"
                )
            else:
                avb_cmd += " --algorithm NONE"

            result = self._run_cmd(avb_cmd, check=False)
            if result.returncode != 0:
                raise RuntimeError(f"为 {output_file} 添加 AVB hash footer 失败")
            if (bootimgs_dir / output_file).stat().st_size != 64 * 1024 * 1024:
                raise RuntimeError(f"{output_file} 未生成预期的 64 MiB AVB 镜像")

            # This branch only emits explicitly labelled no-KPM artifacts.
            base, ext = output_file.rsplit(".", 1)
            labeled_output = f"{base}-nokpm.{ext}"

            dest = self.work_dir / (
                f"{self.config.android_version}-{self.config.kernel_version}"
                f".{self.config.sub_level}-{self.config.os_patch_level}-{labeled_output}"
            )
            shutil.copy2(bootimgs_dir / output_file, dest)
            artifacts.append(str(dest))

    def create_anykernel_zips(self) -> list:
        logger.info("=== 创建 AnyKernel3 ZIP 文件 ===")
        self._chdir(self.work_dir)
        artifacts = []
        ak3_dir = self.anykernel_dir

        for image_file, suffix in [("Image", ""), ("Image.lz4", "-lz4"), ("Image.gz", "-gz")]:
            image_path = self.work_dir / image_file
            if not image_path.exists():
                continue
            zip_name = f"{self.config.android_version}-{self.config.kernel_version}.{self.config.sub_level}-{self.config.os_patch_level}-AnyKernel3{suffix}-nokpm.zip"
            self._run_cmd(
                f"cp {shlex.quote(str(image_path))} {shlex.quote(str(ak3_dir / image_file))}"
            )
            self._chdir(ak3_dir)
            zip_path = self.work_dir / zip_name
            result = self._run_cmd(
                f"zip -r {shlex.quote(str(zip_path))} ./*",
                check=False,
            )
            (ak3_dir / image_file).unlink(missing_ok=True)
            if result.returncode != 0 or not zip_path.is_file() or zip_path.stat().st_size == 0:
                raise RuntimeError(f"生成 AnyKernel3 失败: {zip_name}")
            artifacts.append(str(zip_path))
            self._chdir(self.work_dir)
        return artifacts

    def build(self) -> BuildResult:
        import time
        start_time = time.time()
        logger.info("=" * 50)
        logger.info(f"开始 GKI Kernel 构建 - {self.config.config_name}")
        logger.info("=" * 50)

        try:
            self.clone_repositories()
            self.clone_toolchain()
            self.setup_repo_tool()
            self.init_and_sync_kernel()
            self.add_kernel_supatch()
            self.add_kernelsu()
            self.apply_android14_61_sucompat_fix()
            self.add_bbg()
            self.apply_susfs_patches()
            self.apply_sukisu_patches()
            self.verify_android14_61_sucompat_boundary()
            self.apply_zram_patches()
            self.apply_task_mmu_fixes()
            self.configure_kernel()
            self.configure_kernel_name()
            self.show_kernel_config()
            self.verify_no_kpm_configuration()

            if not self.build_kernel():
                return BuildResult(success=False, config=self.config, message="内核编译失败", build_time=time.time() - start_time)

            checked_configs = self.verify_no_kpm_configuration()
            artifacts = []
            artifacts.extend(self.prepare_boot_images())
            artifacts.extend(self.create_anykernel_zips())
            artifacts = self.stage_final_artifacts(artifacts, checked_configs)

            build_time = time.time() - start_time
            logger.info(f"构建成功! 耗时: {build_time:.2f} 秒, 生成 {len(artifacts)} 个产物")
            return BuildResult(success=True, config=self.config, message="构建成功", artifacts=artifacts, build_time=build_time)
        except Exception as e:
            logger.error(f"构建过程出错: {e}")
            return BuildResult(success=False, config=self.config, message=str(e), build_time=time.time() - start_time)
