"""
Tests for KPM safety policy, CONFIG_KPM conditionality, and artifact naming.

Run with:
    python3 -m unittest discover -s .github/workflows/scripts/tests -p "test_*.py" -v
or:
    python3 -m pytest .github/workflows/scripts/tests/test_kpm_safety.py -v
"""
import sys
import os
import unittest
import tempfile
import json
from pathlib import Path
from unittest.mock import patch, MagicMock, call

# Allow importing from the scripts directory
sys.path.insert(0, str(Path(__file__).parent.parent))

from config import (
    BuildConfig, KPM_BLOCKED_TARGETS, KPM_EXPERIMENTAL_TARGETS,
    KPM_FATAL_WARNING_PATTERNS, KPM_SUPERKEY_ADVISORY,
    KPM_KNOWN_INSECURE_SUPERKEY,
)


class TestKpmTargetBlocking(unittest.TestCase):
    def _cfg(self, av, kv, use_kpm=True, override=False):
        return BuildConfig(android_version=av, kernel_version=kv,
                          sub_level="157", os_patch_level="2025-12",
                          use_kpm=use_kpm, kpm_experimental_override=override)

    def test_android14_61_kpm_blocked_without_override(self):
        with self.assertRaises(ValueError) as ctx:
            self._cfg("android14", "6.1", use_kpm=True, override=False)
        self.assertIn("BLOCKED", str(ctx.exception))
        self.assertIn("android14", str(ctx.exception))

    def test_android14_61_kpm_allowed_with_override(self):
        cfg = self._cfg("android14", "6.1", use_kpm=True, override=True)
        self.assertTrue(cfg.use_kpm)
        self.assertTrue(cfg.kpm_experimental_override)

    def test_android14_61_nokpm_always_allowed(self):
        cfg = self._cfg("android14", "6.1", use_kpm=False, override=False)
        self.assertFalse(cfg.use_kpm)

    def test_kpm_blocked_set_is_nonempty(self):
        self.assertGreater(len(KPM_BLOCKED_TARGETS), 0)
        self.assertIn(("android14", "6.1"), KPM_BLOCKED_TARGETS)

    def test_kpm_experimental_set_does_not_overlap_blocked(self):
        overlap = KPM_BLOCKED_TARGETS & KPM_EXPERIMENTAL_TARGETS
        self.assertEqual(overlap, frozenset())


class TestKpmConfigDefault(unittest.TestCase):
    def test_default_use_kpm_is_false(self):
        cfg = BuildConfig(android_version="android13", kernel_version="5.15",
                          sub_level="148", os_patch_level="2024-05")
        self.assertFalse(cfg.use_kpm,
                         "use_kpm default changed from False – safety regression")


class TestCliDefaultNokpm(unittest.TestCase):
    def _parse(self, extra_args):
        import build as build_mod
        saved = sys.argv
        try:
            sys.argv = ["build.py", "--android", "android13", "--kernel", "5.15",
                        "--sub-level", "148", "--os-patch", "2024-05"] + extra_args
            return build_mod.parse_args()
        finally:
            sys.argv = saved

    def test_no_kpm_flag_gives_use_kpm_false(self):
        args = self._parse([])
        self.assertFalse(getattr(args, 'kpm', False))

    def test_kpm_flag_gives_use_kpm_true(self):
        args = self._parse(["--kpm"])
        self.assertTrue(args.kpm)

    def test_create_build_config_no_kpm_flag(self):
        import build as build_mod
        args = self._parse([])
        cfg = build_mod.create_build_config(args)
        self.assertFalse(cfg.use_kpm)

    def test_create_build_config_with_kpm_flag(self):
        import build as build_mod
        args = self._parse(["--kpm"])
        cfg = build_mod.create_build_config(args)
        self.assertTrue(cfg.use_kpm)


class TestConfigureKpm(unittest.TestCase):
    def _make_builder(self, av, kv, use_kpm, override=False):
        from kernel_builder import KernelBuilder
        cfg = BuildConfig(android_version=av, kernel_version=kv,
                          sub_level="148", os_patch_level="2024-05",
                          use_kpm=use_kpm, kpm_experimental_override=override)
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            builder = KernelBuilder.__new__(KernelBuilder)
            builder.config = cfg
            builder.workspace = workspace
            builder.work_dir = workspace / cfg.config_name
            defconfig_dir = builder.work_dir / "common/arch/arm64/configs"
            defconfig_dir.mkdir(parents=True)
            defconfig = defconfig_dir / "gki_defconfig"
            defconfig.write_text("# base config\n")
            builder._configure_kpm()
            return defconfig.read_text()

    def test_nokpm_writes_config_kpm_n(self):
        content = self._make_builder("android13", "5.15", use_kpm=False)
        self.assertIn("CONFIG_KPM=n", content)
        self.assertNotIn("CONFIG_KPM=y", content)

    def test_kpm_writes_config_kpm_y(self):
        content = self._make_builder("android13", "5.15", use_kpm=True)
        self.assertIn("CONFIG_KPM=y", content)
        self.assertNotIn("CONFIG_KPM=n", content)

    def test_no_unconditional_kpm_in_template(self):
        from kernel_builder import KernelBuilder
        self.assertNotIn("CONFIG_KPM=y", KernelBuilder.KERNEL_CONFIG_TEMPLATE)


class TestKernel66KpmRaises(unittest.TestCase):
    def test_kernel_66_use_kpm_raises(self):
        from kernel_builder import KernelBuilder
        cfg = BuildConfig(android_version="android15", kernel_version="6.6",
                          sub_level="50", os_patch_level="2024-10", use_kpm=True)
        with tempfile.TemporaryDirectory() as tmp:
            builder = KernelBuilder.__new__(KernelBuilder)
            builder.config = cfg
            builder.workspace = Path(tmp)
            builder.work_dir = Path(tmp) / cfg.config_name
            builder.work_dir.mkdir(parents=True)
            builder.shell = MagicMock()
            builder.env = {}
            builder.kpm_was_patched = False
            with self.assertRaises(RuntimeError) as ctx:
                builder.patch_kpm_image()
            self.assertIn("6.6", str(ctx.exception))

    def test_kernel_66_no_kpm_does_not_raise(self):
        from kernel_builder import KernelBuilder
        cfg = BuildConfig(android_version="android15", kernel_version="6.6",
                          sub_level="50", os_patch_level="2024-10", use_kpm=False)
        with tempfile.TemporaryDirectory() as tmp:
            builder = KernelBuilder.__new__(KernelBuilder)
            builder.config = cfg
            builder.workspace = Path(tmp)
            builder.work_dir = Path(tmp) / cfg.config_name
            builder.work_dir.mkdir(parents=True)
            builder.shell = MagicMock()
            builder.env = {}
            builder.kpm_was_patched = False
            builder.patch_kpm_image()
            self.assertFalse(builder.kpm_was_patched)


class TestParsePatcherOutput(unittest.TestCase):
    def _parse(self, text):
        from kernel_builder import KernelBuilder
        return KernelBuilder._parse_patcher_output(text)

    def test_cant_find_relocation_table_is_NOT_fatal(self):
        out = "  can't find arm64 relocation table\n  patching kernel...\n"
        self.assertEqual(self._parse(out), [],
                         "can't find arm64 relocation table must NOT be fatal")

    def test_cfi_slowpath_is_NOT_fatal(self):
        out = "no symbol: __cfi_slowpath\nno symbol: __cfi_slowpath_diag\n"
        self.assertEqual(self._parse(out), [],
                         "no symbol: __cfi_slowpath must NOT be fatal")

    def test_patching_failed_IS_fatal(self):
        self.assertTrue(self._parse("patching failed\n"))

    def test_fatal_error_IS_fatal(self):
        self.assertTrue(self._parse("fatal error: cannot proceed\n"))

    def test_relocation_failed_IS_fatal(self):
        self.assertTrue(self._parse("relocation failed at offset 0x1234\n"))

    def test_clean_output_no_match(self):
        out = ("kpimg version: 0xd00\ncompile time: 2026-03-15\n"
               "patching tcp_init_sock...\npatching kallsyms_lookup_name...\ndone\n")
        self.assertEqual(self._parse(out), [])

    def test_case_insensitive_fatal_error(self):
        self.assertTrue(self._parse("FATAL ERROR: cannot proceed\n"))


class TestShowKernelConfig(unittest.TestCase):
    def _make_builder_with_defconfig(self, content):
        from kernel_builder import KernelBuilder
        cfg = BuildConfig(android_version="android13", kernel_version="5.15",
                          sub_level="148", os_patch_level="2024-05", use_kpm=False)
        tmp = tempfile.mkdtemp()
        workspace = Path(tmp)
        builder = KernelBuilder.__new__(KernelBuilder)
        builder.config = cfg
        builder.workspace = workspace
        builder.work_dir = workspace / cfg.config_name
        builder.shell = MagicMock()
        builder.env = {}
        defconfig_dir = builder.work_dir / "common/arch/arm64/configs"
        defconfig_dir.mkdir(parents=True)
        (defconfig_dir / "gki_defconfig").write_text(content)
        return builder, tmp

    def _get_kpm_log_lines(self, builder, tmp):
        import logging, kernel_builder as kb_mod
        log_records = []
        class Cap(logging.Handler):
            def emit(self, r): log_records.append(r.getMessage())
        h = Cap()
        kb_mod.logger.addHandler(h)
        try:
            builder.show_kernel_config()
        finally:
            kb_mod.logger.removeHandler(h)
            import shutil; shutil.rmtree(tmp, ignore_errors=True)
        return [l for l in log_records if "KPM" in l]

    def test_config_kpm_n_reported_as_disabled(self):
        builder, tmp = self._make_builder_with_defconfig("CONFIG_KPM=n\n")
        lines = self._get_kpm_log_lines(builder, tmp)
        self.assertTrue(any("已禁用" in l for l in lines), f"Got: {lines}")
        self.assertFalse(any("已启用" in l for l in lines), f"Got: {lines}")

    def test_config_kpm_y_reported_as_enabled(self):
        builder, tmp = self._make_builder_with_defconfig("CONFIG_KPM=y\n")
        lines = self._get_kpm_log_lines(builder, tmp)
        self.assertTrue(any("已启用" in l for l in lines), f"Got: {lines}")

    def test_config_kpm_absent_reported_as_not_configured(self):
        builder, tmp = self._make_builder_with_defconfig("CONFIG_KSU=y\n")
        lines = self._get_kpm_log_lines(builder, tmp)
        self.assertTrue(any("未配置" in l for l in lines), f"Got: {lines}")


class TestListMatrix(unittest.TestCase):
    def test_list_matrix_runs_without_error(self):
        import build as build_mod
        from io import StringIO
        captured = StringIO()
        old_stdout = sys.stdout
        sys.stdout = captured
        try:
            build_mod.list_matrix()
        finally:
            sys.stdout = old_stdout
        self.assertIn("android", captured.getvalue().lower())


class TestArtifactNaming(unittest.TestCase):
    def _collect_artifact_names(self, av, kv, use_kpm, override=False, kpm_was_patched=None):
        from kernel_builder import KernelBuilder
        cfg = BuildConfig(android_version=av, kernel_version=kv,
                          sub_level="148", os_patch_level="2024-05",
                          use_kpm=use_kpm, kpm_experimental_override=override)
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            builder = KernelBuilder.__new__(KernelBuilder)
            builder.config = cfg
            builder.workspace = workspace
            builder.work_dir = workspace / cfg.config_name
            builder.work_dir.mkdir(parents=True)
            builder.shell = MagicMock()
            builder.env = {}
            builder.kpm_was_patched = use_kpm if kpm_was_patched is None else kpm_was_patched
            bootimgs_dir = workspace / "bootimgs"
            bootimgs_dir.mkdir()
            (bootimgs_dir / "Image.lz4").write_bytes(b"\x00" * 64)
            artifacts = []
            def fake_run(cmd, **kwargs):
                r = MagicMock(); r.returncode = 0; r.stdout = ""; r.stderr = ""
                if "--output" in cmd:
                    parts = cmd.split()
                    idx = parts.index("--output")
                    (bootimgs_dir / parts[idx+1]).write_bytes(b"\x00" * (64*1024*1024))
                return r
            builder._run_cmd = fake_run
            builder._chdir = lambda p: None
            builder._create_boot_image_variants(bootimgs_dir, artifacts, has_ramdisk=False)
            return [Path(a).name for a in artifacts]

    def test_kpm_artifacts_include_kpm_label(self):
        names = self._collect_artifact_names("android13", "5.15", use_kpm=True)
        self.assertTrue(names)
        for n in names:
            self.assertTrue("-kpm" in n or "-EXPERIMENTAL-KPM" in n, f"Missing label: {n}")

    def test_nokpm_artifacts_include_nokpm_label(self):
        names = self._collect_artifact_names("android13", "5.15", use_kpm=False)
        self.assertTrue(names)
        for n in names:
            self.assertIn("-nokpm", n, f"Missing -nokpm: {n}")

    def test_kpm_and_nokpm_names_are_distinct(self):
        kpm = set(self._collect_artifact_names("android13", "5.15", use_kpm=True))
        nokpm = set(self._collect_artifact_names("android13", "5.15", use_kpm=False))
        self.assertEqual(kpm & nokpm, set())

    def test_blocked_target_experimental_override_gets_experimental_label(self):
        names = self._collect_artifact_names("android14", "6.1", use_kpm=True, override=True)
        self.assertTrue(names)
        for n in names:
            self.assertIn("-EXPERIMENTAL-KPM", n, f"Missing EXPERIMENTAL label: {n}")

    def test_kpm_was_patched_false_gives_nokpm_even_when_use_kpm_true(self):
        names = self._collect_artifact_names("android13", "5.15", use_kpm=True, kpm_was_patched=False)
        self.assertTrue(names)
        for n in names:
            self.assertIn("-nokpm", n, f"kpm_was_patched=False must give -nokpm, got: {n}")

    def test_no_bare_boot_img_in_artifacts(self):
        names = self._collect_artifact_names("android13", "5.15", use_kpm=True)
        for n in names:
            self.assertNotEqual(n, "boot-lz4.img")
            self.assertNotEqual(n, "boot.img")


class TestAnyKernelZipLabel(unittest.TestCase):
    def _collect_zip_names(self, use_kpm, kpm_was_patched=None):
        from kernel_builder import KernelBuilder
        cfg = BuildConfig(android_version="android13", kernel_version="5.15",
                          sub_level="148", os_patch_level="2024-05", use_kpm=use_kpm)
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            builder = KernelBuilder.__new__(KernelBuilder)
            builder.config = cfg
            builder.workspace = workspace
            builder.work_dir = workspace / cfg.config_name
            builder.work_dir.mkdir(parents=True)
            builder.anykernel_dir = workspace / "AnyKernel3"
            builder.anykernel_dir.mkdir(parents=True)
            builder.shell = MagicMock()
            builder.env = {}
            builder.kpm_was_patched = use_kpm if kpm_was_patched is None else kpm_was_patched
            (builder.work_dir / "Image").write_bytes(b"\x00" * 16)
            (builder.work_dir / "Image-lz4").write_bytes(b"\x00" * 16)
            def fake_run(cmd, **kwargs):
                r = MagicMock(); r.returncode = 0; return r
            builder._run_cmd = fake_run
            builder._chdir = lambda p: None
            return builder.create_anykernel_zips()

    def test_kpm_zip_has_kpm_label(self):
        zips = self._collect_zip_names(use_kpm=True)
        self.assertTrue(zips)
        for z in zips:
            n = Path(z).name
            self.assertTrue("-kpm" in n or "-EXPERIMENTAL-KPM" in n, f"Missing KPM label: {n}")

    def test_nokpm_zip_has_nokpm_label(self):
        zips = self._collect_zip_names(use_kpm=False)
        self.assertTrue(zips)
        for z in zips:
            self.assertIn("-nokpm", Path(z).name, f"Missing -nokpm: {Path(z).name}")

    def test_no_unlabeled_zip(self):
        for use_kpm in [True, False]:
            for z in self._collect_zip_names(use_kpm=use_kpm):
                n = Path(z).name
                self.assertFalse(n.endswith("AnyKernel3.zip") or n.endswith("AnyKernel3-lz4.zip"),
                                 f"Unlabeled ZIP: {n}")


class TestKpmSecurityAdvisory(unittest.TestCase):
    def test_advisory_mentions_insecure_key(self):
        self.assertIn(KPM_KNOWN_INSECURE_SUPERKEY, KPM_SUPERKEY_ADVISORY)

    def test_advisory_is_nonempty(self):
        self.assertTrue(KPM_SUPERKEY_ADVISORY.strip())

    def test_advisory_does_not_claim_arbitrary_root_shell(self):
        self.assertNotIn("any holder of a root shell", KPM_SUPERKEY_ADVISORY.lower())


class TestKpmManifest(unittest.TestCase):
    def _write_manifest(self, patcher_output="patching...\ndone\n", kernelsu_commit=None):
        from kernel_builder import KernelBuilder
        cfg = BuildConfig(android_version="android13", kernel_version="5.15",
                          sub_level="148", os_patch_level="2024-05",
                          use_kpm=True, kernelsu_commit=kernelsu_commit)
        builder = KernelBuilder.__new__(KernelBuilder)
        builder.config = cfg
        with tempfile.TemporaryDirectory() as tmp:
            image_dir = Path(tmp)
            builder._write_kpm_manifest(image_dir, "aabbcc", "ddeeff", patcher_output)
            return json.loads((image_dir / "kpm_build_manifest.json").read_text())

    def test_manifest_has_patching_ran(self):
        data = self._write_manifest()
        self.assertTrue(data["kpm"]["patching_ran"])

    def test_manifest_has_patcher_repo(self):
        data = self._write_manifest()
        self.assertIn("SukiSU_patch", data["kpm"]["patcher_repo"])

    def test_manifest_no_literal_unspecified_head(self):
        data = self._write_manifest(kernelsu_commit=None)
        build_str = json.dumps(data["build"])
        self.assertNotIn("unspecified-HEAD-main", build_str)
        self.assertNotIn("unspecified-HEAD", build_str)

    def test_manifest_superkey_redacted_from_output(self):
        insecure_output = f"using superkey: {KPM_KNOWN_INSECURE_SUPERKEY}\npatching done\n"
        data = self._write_manifest(patcher_output=insecure_output)
        stored = data["kpm"].get("patcher_output_redacted", "")
        self.assertNotIn(KPM_KNOWN_INSECURE_SUPERKEY, stored)
        self.assertIn("<redacted>", stored)

    def test_manifest_has_expected_fields(self):
        data = self._write_manifest()
        self.assertEqual(data["manifest_version"], 1)
        self.assertEqual(data["kpm"]["original_image_sha256"], "aabbcc")
        self.assertEqual(data["kpm"]["patched_image_sha256"], "ddeeff")
        self.assertFalse(data["safety"]["device_runtime_validated"])
        self.assertTrue(data["safety"]["structural_check_only"])
        self.assertIn("patcher_commit", data["kpm"])
        self.assertIn("superkey_advisory", data["kpm"])

    def test_manifest_uses_utc_aware_datetime(self):
        import datetime
        ts = self._write_manifest()["generated_at"]
        dt = datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
        self.assertIsNotNone(dt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
