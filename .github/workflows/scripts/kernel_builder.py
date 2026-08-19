import os
import subprocess
import logging
import re
import hashlib
import shlex
import shutil
from pathlib import Path
from typing import Optional, Callable
from dataclasses import dataclass, field

from config import (BuildConfig, KSU_REPO_CONFIG, SUSFS_REPO_CONFIG, SUKISU_PATCH_REPO_CONFIG,
                   ANYKERNEL_CONFIG, KERNEL_PATCHES_CONFIG, BBG_CONFIG, TOOLCHAIN_CONFIG,
                   LEGACY_FIXES, OP8E_PATCH_URL, KPM_PATCH_URL, KPM_PATCH_SHA256,
                   KPM_PATCH_COMMIT, KPM_BLOCKED_TARGETS, KPM_EXPERIMENTAL_TARGETS,
                   KPM_FATAL_WARNING_PATTERNS, KPM_SUPERKEY_ADVISORY)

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
# CONFIG_KPM is set conditionally by _configure_kpm() based on use_kpm flag.
# Do NOT add CONFIG_KPM here; it would override the conditional setting.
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
        self.kpm_was_patched = False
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

    def _apply_susfs_commit(self):
        if not self.config.susfs_commit or not self.susfs_dir.exists():
            return
        self._chdir(self.susfs_dir)
        if self.config.susfs_commit.startswith("HEAD~"):
            self._run_cmd("git fetch origin", check=False)
            self._run_cmd(f"git reset --hard {self.config.susfs_commit}", check=False)
        else:
            self._run_cmd("git fetch origin", check=False)
            self._run_cmd(f"git checkout {self.config.susfs_commit}", check=False)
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
                self._run_cmd(f"git checkout {self.config.kernelsu_commit}", check=False)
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

        self._configure_kpm()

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

    def _configure_kpm(self):
        """Write CONFIG_KPM=y or CONFIG_KPM=n based on use_kpm.

        CONFIG_KPM must be set explicitly so a 'KPM disabled' build cannot
        silently carry an active KPM configuration.  Previously the template
        always wrote CONFIG_KPM=y, meaning --no-kpm only skipped the post-link
        patch while the compiled kernel still had KPM support built in.
        """
        config_file = self.work_dir / "common/arch/arm64/configs/gki_defconfig"
        if not config_file.exists():
            logger.warning("gki_defconfig not found, skipping CONFIG_KPM write")
            return
        value = "y" if self.config.use_kpm else "n"
        with open(config_file, "a") as f:
            f.write(f"CONFIG_KPM={value}\n")
        logger.info("Wrote CONFIG_KPM=%s to defconfig (use_kpm=%s)", value, self.config.use_kpm)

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
        
        config_lines = [line.strip() for line in lines if line.strip().startswith("CONFIG_")]
        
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
            if enabled:
                status = "已启用"
            elif present:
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
                result = self._run_cmd("tools/bazel build --disk_cache=/home/runner/.cache/bazel --config=fast --lto=thin //common:kernel_aarch64_dist", check=False)

            if result.returncode == 0:
                logger.info("=== 内核编译成功 ===")
                return True
            logger.error(f"内核编译失败: {result.stderr if result.stderr else 'Unknown error'}")
            return False
        except Exception as e:
            logger.error(f"编译过程出错: {e}")
            return False

    # -----------------------------------------------------------------------
    # KPM patcher warning patterns that indicate the binary patch is unsafe.
    # Compiled from KPM_FATAL_WARNING_PATTERNS in config.py.
    # -----------------------------------------------------------------------
    _KPM_FATAL_RE: list = []   # populated lazily in patch_kpm_image()

    @staticmethod
    def _parse_patcher_output(output: str) -> list[str]:
        """Return a list of fatal warning lines found in patcher output.

        Matches are case-insensitive.  An empty list means no fatal warnings.
        """
        import re as _re
        found = []
        for pattern in KPM_FATAL_WARNING_PATTERNS:
            for line in output.splitlines():
                if _re.search(pattern, line, _re.IGNORECASE):
                    found.append(line.strip())
                    break   # one match per pattern is enough
        return found

    def _write_kpm_manifest(self, image_dir: Path, original_digest: str,
                            patched_digest: str, patcher_output: str):
        """Write a JSON manifest recording every verifiable fact about a
        KPM-patched build so that CI validation is semantic, not just structural.
        """
        import json, datetime
        target = (self.config.android_version, self.config.kernel_version)
        # Redact known sensitive values from patcher output before storing.
        from config import KPM_KNOWN_INSECURE_SUPERKEY
        redacted_output = patcher_output.replace(KPM_KNOWN_INSECURE_SUPERKEY, "<redacted>") if patcher_output else ""

        manifest = {
            "manifest_version": 1,
            "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "build": {
                "android_version": self.config.android_version,
                "kernel_version": self.config.kernel_version,
                "sub_level": self.config.sub_level,
                "os_patch_level": self.config.os_patch_level,
                "kernelsu_commit": self.config.kernelsu_commit or None,
                "kernelsu_commit_note": (
                    "Fetched from floating main branch — exact commit unresolved"
                    if not self.config.kernelsu_commit else None
                ),
                "susfs_commit": self.config.susfs_commit or None,
                "susfs_commit_note": (
                    "Fetched from floating branch — exact commit unresolved"
                    if not self.config.susfs_commit else None
                ),
            },
            "kpm": {
                "patching_ran": True,
                "patcher_repo": "https://github.com/ShirkNeko/SukiSU_patch",
                "patcher_commit": KPM_PATCH_COMMIT,
                "patcher_sha256": KPM_PATCH_SHA256,
                "original_image_sha256": original_digest,
                "patched_image_sha256": patched_digest,
                "is_blocked_target": target in KPM_BLOCKED_TARGETS,
                "is_experimental_target": target in KPM_EXPERIMENTAL_TARGETS,
                "experimental_override": self.config.kpm_experimental_override,
                "superkey_advisory": KPM_SUPERKEY_ADVISORY,
                "patcher_output_redacted": redacted_output,
            },
            "safety": {
                "device_runtime_validated": False,
                "structural_check_only": True,
                "note": (
                    "Structural checks (patcher exit code, oImage existence, "
                    "LZ4 round-trip) have passed.  No device boot test was "
                    "performed.  Treat this artifact as UNTESTED until "
                    "successful fastboot-boot validation is confirmed."
                ),
            },
        }
        manifest_path = image_dir / "kpm_build_manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2))
        logger.info("KPM build manifest written to %s", manifest_path)

    def patch_kpm_image(self):
        if self.config.kernel_version == "6.6":
            if self.config.use_kpm:
                raise RuntimeError(
                    "KPM post-link patching is not implemented for kernel 6.6. "
                    "Set use_kpm=False for this target."
                )
            return
        if not self.config.use_kpm:
            return

        # Belt-and-suspenders: the BuildConfig constructor already rejects
        # blocked targets, but re-check here in case the object was mutated.
        target = (self.config.android_version, self.config.kernel_version)
        if target in KPM_BLOCKED_TARGETS and not self.config.kpm_experimental_override:
            raise RuntimeError(
                f"KPM post-link patching is blocked for {target}. "
                f"Set kpm_experimental_override=True to override."
            )
        if target in KPM_EXPERIMENTAL_TARGETS or (
                target in KPM_BLOCKED_TARGETS and self.config.kpm_experimental_override):
            logger.warning("=" * 70)
            logger.warning("EXPERIMENTAL KPM BUILD: target %s/%s has not been",
                           self.config.android_version, self.config.kernel_version)
            logger.warning("device-validated with the post-link binary patch.")
            logger.warning("=" * 70)

        logger.warning(KPM_SUPERKEY_ADVISORY)

        logger.info("=== 修补 Image 文件 (KPM) ===")
        self._chdir(self.work_dir)

        if self.config.android_version in ["android12", "android13"]:
            image_dir = self.work_dir / f"out/{self.config.android_version}-{self.config.kernel_version}/dist"
        else:
            image_dir = self.work_dir / "bazel-bin/common/kernel_aarch64"

        if not image_dir.exists():
            raise RuntimeError(f"找不到 KPM 目标目录: {image_dir}")
        self._chdir(image_dir)

        image = image_dir / "Image"
        if not image.exists():
            raise RuntimeError(f"找不到 KPM 目标 Image: {image}")

        # Proactively delete any pre-existing Image.lz4 so a stale unpatched
        # file can never survive into the artifact directory.  We will
        # regenerate it from the patched Image after the patch succeeds.
        lz4_image = image_dir / "Image.lz4"
        if lz4_image.exists():
            lz4_image.unlink()
            logger.info("Deleted pre-existing Image.lz4 to prevent stale artefact")

        patcher = image_dir / "kpm_patcher"
        result = self._run_cmd(
            f"curl --fail --location --silent --show-error "
            f"{shlex.quote(KPM_PATCH_URL)} -o {shlex.quote(str(patcher))}",
            check=False,
        )
        if result.returncode != 0 or not patcher.exists():
            raise RuntimeError("KPM 修补器下载失败")

        patcher_digest = self._sha256_file(patcher)
        if patcher_digest != KPM_PATCH_SHA256:
            raise RuntimeError(
                f"KPM 修补器 SHA-256 不匹配: {patcher_digest}"
            )
        patcher.chmod(0o755)

        original_digest = self._sha256_file(image)
        output_image = image_dir / "oImage"
        if output_image.exists():
            output_image.unlink()

        # Capture patcher stdout+stderr so we can parse for fatal warnings.
        # The patcher may exit 0 while still reporting CFI/relocation errors
        # that guarantee a boot failure.
        patcher_result = self._run_cmd(
            "./kpm_patcher",
            check=False,
            capture_output=True,
        )
        patcher_output = (patcher_result.stdout or "") + (patcher_result.stderr or "")
        if patcher_output.strip():
            logger.info("KPM patcher output:\n%s", patcher_output)

        # Fail immediately on any known-fatal warning pattern.
        fatal_warnings = self._parse_patcher_output(patcher_output)
        if fatal_warnings:
            raise RuntimeError(
                "KPM patcher produced fatal warning(s) that indicate the "
                "patched kernel will not boot safely:\n"
                + "\n".join(f"  • {w}" for w in fatal_warnings)
                + "\n\nAborting to prevent another unbootable image. "
                "Resolve the relocation/CFI/PAC incompatibility before "
                "retrying."
            )

        if patcher_result.returncode != 0:
            raise RuntimeError(f"KPM 修补器执行失败，退出码: {patcher_result.returncode}")
        if not output_image.exists() or output_image.stat().st_size == 0:
            raise RuntimeError("KPM 修补器未生成有效的 oImage")

        patched_digest = self._sha256_file(output_image)
        if patched_digest == original_digest:
            raise RuntimeError("KPM 修补后的 Image 与原始 Image 完全相同")

        os.replace(output_image, image)
        logger.info(
            "KPM Image 修补完成: %s -> %s",
            original_digest,
            patched_digest,
        )

        # Regenerate Image.lz4 from the patched Image and round-trip verify.
        # Image.lz4 was deleted above, so this file is guaranteed to come
        # from the patched Image.
        lz4_output = image_dir / "Image.lz4.kpm"
        lz4_verify = image_dir / ".Image.lz4.verify"
        for temporary in [lz4_output, lz4_verify]:
            if temporary.exists():
                temporary.unlink()

        result = self._run_cmd(
            "lz4 -l -12 --favor-decSpeed Image Image.lz4.kpm",
            check=False,
        )
        if result.returncode != 0 or not lz4_output.exists():
            raise RuntimeError("无法为 KPM Image 重新生成 Image.lz4")

        result = self._run_cmd(
            "lz4 --decompress --force Image.lz4.kpm .Image.lz4.verify",
            check=False,
        )
        if result.returncode != 0 or not lz4_verify.exists():
            raise RuntimeError("无法验证重新生成的 KPM Image.lz4")
        if self._sha256_file(lz4_verify) != patched_digest:
            raise RuntimeError("KPM Image.lz4 解压后与修补 Image 不一致")

        os.replace(lz4_output, lz4_image)
        lz4_verify.unlink()
        logger.info("已基于 KPM Image 重新生成并验证 Image.lz4")

        self._write_kpm_manifest(image_dir, original_digest, patched_digest, patcher_output)
        self.kpm_was_patched = True

    def prepare_boot_images(self) -> list:
        logger.info("=== 准备启动镜像 ===")
        self._chdir(self.work_dir)
        bootimgs_dir = self.work_dir / "bootimgs"
        bootimgs_dir.mkdir(exist_ok=True)
        artifacts = []

        if self.config.android_version in ["android12", "android13"]:
            image_source = self.work_dir / f"out/{self.config.android_version}-{self.config.kernel_version}/dist"
        else:
            image_source = self.work_dir / "bazel-bin/common/kernel_aarch64"

        for image_name in ["Image", "Image.lz4"]:
            src = image_source / image_name
            if src.exists():
                self._run_cmd(f"cp {src} {bootimgs_dir}/ && cp {src} {self.work_dir}/", check=False)

        if (self.work_dir / "Image").exists():
            self._run_cmd("gzip -n -k -f -9 Image", check=False)

        if self.config.android_version == "android12":
            self._prepare_android12_boot_images(bootimgs_dir, artifacts)
        else:
            self._prepare_boot_images_generic(bootimgs_dir, artifacts)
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

    def _prepare_boot_images_generic(self, bootimgs_dir: Path, artifacts: list):
        self._chdir(bootimgs_dir)
        self._create_boot_image_variants(bootimgs_dir, artifacts, has_ramdisk=False)

    def _create_boot_image_variants(self, bootimgs_dir: Path, artifacts: list, has_ramdisk: bool = False):
        self._chdir(bootimgs_dir)
        if (bootimgs_dir / "Image").exists():
            self._run_cmd("gzip -n -k -f -9 Image", check=False)

        # KPM label is appended to artifact names so KPM and non-KPM artifacts
        # can never be confused, and so reviewers can immediately see whether
        # a given image carries the post-link binary patch.
        target = (self.config.android_version, self.config.kernel_version)
        if self.kpm_was_patched:
            if (target in KPM_BLOCKED_TARGETS and self.config.kpm_experimental_override) \
                    or target in KPM_EXPERIMENTAL_TARGETS:
                kpm_label = "-EXPERIMENTAL-KPM"
            else:
                kpm_label = "-kpm"
        else:
            kpm_label = "-nokpm"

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

            # Embed KPM label in the artifact filename.
            base, ext = output_file.rsplit(".", 1)
            labeled_output = f"{base}{kpm_label}.{ext}"
            labeled_path = bootimgs_dir / labeled_output
            shutil.copy2(bootimgs_dir / output_file, labeled_path)

            dest = self.work_dir / (
                f"{self.config.android_version}-{self.config.kernel_version}"
                f".{self.config.sub_level}-{self.config.os_patch_level}-{labeled_output}"
            )
            shutil.copy2(labeled_path, dest)
            artifacts.append(str(dest))

    def create_anykernel_zips(self) -> list:
        logger.info("=== 创建 AnyKernel3 ZIP 文件 ===")
        self._chdir(self.work_dir)
        artifacts = []
        ak3_dir = self.anykernel_dir

        for suffix in ["", "-lz4", "-gz"]:
            image_file = f"Image{suffix}"
            image_path = self.work_dir / image_file
            if not image_path.exists():
                continue
            target = (self.config.android_version, self.config.kernel_version)
            kpm_label = "-EXPERIMENTAL-KPM" if (
                self.kpm_was_patched and (
                    (target in KPM_BLOCKED_TARGETS and self.config.kpm_experimental_override)
                    or target in KPM_EXPERIMENTAL_TARGETS
                )
            ) else ("-kpm" if self.kpm_was_patched else "-nokpm")
            zip_name = f"{self.config.android_version}-{self.config.kernel_version}.{self.config.sub_level}-{self.config.os_patch_level}-AnyKernel3{suffix}{kpm_label}.zip"
            self._run_cmd(f"cp {image_path} {ak3_dir}/", check=False)
            self._chdir(ak3_dir)
            self._run_cmd(f"zip -r ../{zip_name} ./*", check=False)
            self._run_cmd(f"rm {ak3_dir}/{image_file}", check=False)
            artifacts.append(str(self.work_dir / zip_name))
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
            self.add_bbg()
            self.apply_susfs_patches()
            self.apply_sukisu_patches()
            self.apply_zram_patches()
            self.apply_task_mmu_fixes()
            self.configure_kernel()
            self.configure_kernel_name()
            self.show_kernel_config()

            if not self.build_kernel():
                return BuildResult(success=False, config=self.config, message="内核编译失败", build_time=time.time() - start_time)

            self.patch_kpm_image()
            artifacts = []
            # Include KPM manifest if it was written
            if self.config.android_version in ["android12", "android13"]:
                _manifest_dir = self.work_dir / f"out/{self.config.android_version}-{self.config.kernel_version}/dist"
            else:
                _manifest_dir = self.work_dir / "bazel-bin/common/kernel_aarch64"
            _manifest = _manifest_dir / "kpm_build_manifest.json"
            if _manifest.exists():
                artifacts.append(str(_manifest))
            artifacts.extend(self.prepare_boot_images())
            artifacts.extend(self.create_anykernel_zips())

            build_time = time.time() - start_time
            logger.info(f"构建成功! 耗时: {build_time:.2f} 秒, 生成 {len(artifacts)} 个产物")
            return BuildResult(success=True, config=self.config, message="构建成功", artifacts=artifacts, build_time=build_time)
        except Exception as e:
            logger.error(f"构建过程出错: {e}")
            return BuildResult(success=False, config=self.config, message=str(e), build_time=time.time() - start_time)
