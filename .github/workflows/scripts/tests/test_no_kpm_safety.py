"""Regression tests for the dedicated no-KPM build branch."""

import json
import hashlib
import shlex
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from config import (BUILD_FLAVOR, BuildConfig, DEFAULT_KERNELSU_COMMIT,
                    DEFAULT_SUSFS_COMMIT)


def make_config(**overrides):
    values = {
        "android_version": "android14",
        "kernel_version": "6.1",
        "sub_level": "157",
        "os_patch_level": "2025-12",
    }
    values.update(overrides)
    return BuildConfig(**values)


class TestNoKpmPublicSurface(unittest.TestCase):
    def test_build_config_has_no_kpm_switch(self):
        cfg = make_config()
        self.assertFalse(hasattr(cfg, "use_kpm"))
        self.assertFalse(hasattr(cfg, "kpm_experimental_override"))
        self.assertEqual(cfg.to_dict()["build_flavor"], "nokpm")

    def test_cli_rejects_kpm_option(self):
        import build

        argv = [
            "build.py", "--android", "android14", "--kernel", "6.1",
            "--sub-level", "157", "--os-patch", "2025-12", "--kpm",
        ]
        with patch.object(sys, "argv", argv), self.assertRaises(SystemExit):
            build.parse_args()

    def test_builder_contains_no_post_link_entrypoint(self):
        source = (Path(__file__).parent.parent / "kernel_builder.py").read_text()
        self.assertNotIn("def patch_kpm_image", source)
        self.assertNotIn("KPM_PATCH_URL", source)
        self.assertNotIn("./kpm_patcher", source)

    def test_config_contains_no_patcher_policy(self):
        source = (Path(__file__).parent.parent / "config.py").read_text()
        self.assertNotIn("KPM_PATCH_COMMIT", source)
        self.assertNotIn("KPM_BLOCKED_TARGETS", source)

    def test_compatible_sukisu_and_susfs_sources_are_pinned_by_default(self):
        cfg = make_config()
        self.assertEqual(cfg.kernelsu_commit, DEFAULT_KERNELSU_COMMIT)
        self.assertEqual(cfg.susfs_commit, DEFAULT_SUSFS_COMMIT)

        import build

        with patch.object(sys, "argv", ["build.py"]):
            args = build.parse_args()
        self.assertEqual(args.ksu_commit, DEFAULT_KERNELSU_COMMIT)
        self.assertEqual(args.susfs_commit, DEFAULT_SUSFS_COMMIT)


class TestAndroid1461SucompatBoundary(unittest.TestCase):
    OLD_HEADER = """int ksu_handle_faccessat(int *dfd, const char __user **filename_user, int *mode, int *__unused_flags);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0) && defined(CONFIG_KSU_SUSFS)
int ksu_handle_stat(int *dfd, struct filename **filename, int *flags);
#else
int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);
#endif // #if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0) && defined(CONFIG_KSU_SUSFS)
"""
    OLD_IMPLEMENTATION = """int ksu_handle_faccessat(int *dfd, const char __user **filename_user, int *mode,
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

    def test_adapts_sukisu_faccessat_to_struct_filename_and_is_idempotent(self):
        from kernel_builder import KernelBuilder

        content, header, adapted = KernelBuilder._adapt_sukisu_faccessat_for_android14_61(
            self.OLD_IMPLEMENTATION, self.OLD_HEADER
        )
        self.assertTrue(adapted)
        self.assertIn("struct filename **filename", header)
        self.assertIn("IS_ERR(*filename)", content)
        self.assertIn("memcpy((void *)((*filename)->name), sh_path", content)
        self.assertIn("#else\n" + self.OLD_IMPLEMENTATION, content)

        same_content, same_header, adapted = (
            KernelBuilder._adapt_sukisu_faccessat_for_android14_61(content, header)
        )
        self.assertFalse(adapted)
        self.assertEqual(same_content, content)
        self.assertEqual(same_header, header)

    def test_unknown_sukisu_layout_fails_closed(self):
        from kernel_builder import KernelBuilder

        with self.assertRaisesRegex(RuntimeError, "拒绝"):
            KernelBuilder._adapt_sukisu_faccessat_for_android14_61(
                "unexpected sucompat.c", "unexpected sucompat.h"
            )

    def test_adapts_all_susfs_bool_feature_callers(self):
        from kernel_builder import KernelBuilder

        old_pair = (
            "+extern struct static_key_true ksu_su_compat_enabled;\n"
            "+\tif (static_branch_likely(&ksu_su_compat_enabled)) {\n"
        )
        content, adapted = KernelBuilder._adapt_susfs_patch_for_sukisu_bool_feature(
            old_pair * 3
        )
        self.assertTrue(adapted)
        self.assertEqual(content.count("+extern bool ksu_su_compat_enabled;"), 3)
        self.assertEqual(content.count("+\tif (likely(ksu_su_compat_enabled)) {"), 3)
        self.assertNotIn("static_branch_likely(&ksu_su_compat_enabled)", content)

    def test_partial_susfs_feature_conversion_fails_closed(self):
        from kernel_builder import KernelBuilder

        with self.assertRaisesRegex(RuntimeError, "拒绝"):
            KernelBuilder._adapt_susfs_patch_for_sukisu_bool_feature(
                "+extern struct static_key_true ksu_su_compat_enabled;\n"
            )

    def test_boundary_verifier_accepts_matching_callers_and_rejects_static_key_drift(self):
        from kernel_builder import KernelBuilder

        with tempfile.TemporaryDirectory() as tmp:
            builder = KernelBuilder.__new__(KernelBuilder)
            builder.config = make_config()
            builder.work_dir = Path(tmp) / "work"
            feature_dir = builder.work_dir / "KernelSU/kernel/feature"
            common_dir = builder.work_dir / "common/fs"
            feature_dir.mkdir(parents=True)
            common_dir.mkdir(parents=True)

            content, header, _ = KernelBuilder._adapt_sukisu_faccessat_for_android14_61(
                self.OLD_IMPLEMENTATION, self.OLD_HEADER
            )
            (feature_dir / "sucompat.c").write_text(content)
            (feature_dir / "sucompat.h").write_text(header)

            caller = (
                "extern bool ksu_su_compat_enabled;\n"
                "if (likely(ksu_su_compat_enabled)) { }\n"
            )
            for name in ["exec.c", "stat.c"]:
                (common_dir / name).write_text(caller)
            (common_dir / "open.c").write_text(
                caller
                + "int ksu_handle_faccessat(int *dfd, struct filename **filename, "
                "int *mode, int *__unused_flags);\n"
            )

            builder.verify_android14_61_sucompat_boundary()
            (common_dir / "open.c").write_text(
                (common_dir / "open.c").read_text()
                + "if (static_branch_likely(&ksu_su_compat_enabled)) { }\n"
            )
            with self.assertRaisesRegex(RuntimeError, "static key"):
                builder.verify_android14_61_sucompat_boundary()


class TestForceDisableKpm(unittest.TestCase):
    def test_removes_every_stale_value_and_writes_not_set(self):
        from kernel_builder import KernelBuilder

        for stale in [
            "CONFIG_KPM=y\n",
            "CONFIG_KPM=m\n",
            "CONFIG_KPM=n\n",
            "# CONFIG_KPM is not set\n",
        ]:
            with self.subTest(stale=stale.strip()), tempfile.TemporaryDirectory() as tmp:
                config_path = Path(tmp) / "gki_defconfig"
                config_path.write_text("CONFIG_KSU=y\n" + stale + "CONFIG_TMPFS=y\n")
                KernelBuilder._force_disable_kpm(config_path)
                content = config_path.read_text()
                self.assertNotRegex(content, r"^CONFIG_KPM=", msg=content)
                self.assertEqual(content.count("# CONFIG_KPM is not set"), 1)

    def test_template_never_enables_kpm(self):
        from kernel_builder import KernelBuilder

        self.assertNotIn("CONFIG_KPM=y", KernelBuilder.KERNEL_CONFIG_TEMPLATE)
        self.assertIn("# CONFIG_KPM is not set", KernelBuilder.KERNEL_CONFIG_TEMPLATE)


class TestNoKpmVerification(unittest.TestCase):
    def make_builder(self, root):
        from kernel_builder import KernelBuilder

        builder = KernelBuilder.__new__(KernelBuilder)
        builder.config = make_config()
        builder.workspace = Path(root)
        builder.work_dir = Path(root) / builder.config.config_name
        config_dir = builder.work_dir / "common/arch/arm64/configs"
        config_dir.mkdir(parents=True)
        (config_dir / "gki_defconfig").write_text("# CONFIG_KPM is not set\n")
        return builder

    def test_valid_disabled_config_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            builder = self.make_builder(tmp)
            checked = builder.verify_no_kpm_configuration()
            self.assertIn("common/arch/arm64/configs/gki_defconfig", checked)

    def test_generated_config_enabling_kpm_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            builder = self.make_builder(tmp)
            generated = builder.work_dir / "bazel-bin/target"
            generated.mkdir(parents=True)
            (generated / ".config").write_text("CONFIG_KPM=y\n")
            with self.assertRaisesRegex(RuntimeError, "invariant"):
                builder.verify_no_kpm_configuration()

    def test_legacy_patcher_output_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            builder = self.make_builder(tmp)
            output = builder.work_dir / "bazel-bin/common/kernel_aarch64"
            output.mkdir(parents=True)
            (output / "kpm_patcher").write_bytes(b"legacy")
            with self.assertRaisesRegex(RuntimeError, "禁止"):
                builder.verify_no_kpm_configuration()


class TestBootArtifactNaming(unittest.TestCase):
    def make_builder(self, root):
        from kernel_builder import KernelBuilder

        builder = KernelBuilder.__new__(KernelBuilder)
        builder.config = make_config()
        builder.work_dir = Path(root) / "work"
        builder.work_dir.mkdir()
        return builder

    def test_aosp_boot_image_is_preserved_and_labeled(self):
        with tempfile.TemporaryDirectory() as tmp:
            builder = self.make_builder(tmp)
            boot_source = Path(tmp) / "kernel_aarch64_dist"
            kernel_source = Path(tmp) / "kernel_aarch64"
            boot_source.mkdir()
            kernel_source.mkdir()
            (kernel_source / "Image.lz4").write_bytes(b"compressed-kernel")
            (boot_source / "boot-lz4.img").write_bytes(b"aosp-avb-boot-image")
            verified = []
            builder._verify_boot_image_kernel = (
                lambda boot, kernel: verified.append((boot.name, kernel.name))
            )

            artifacts = []
            builder._stage_aosp_boot_images(boot_source, kernel_source, artifacts)
            names = [Path(item).name for item in artifacts]
            self.assertEqual(len(names), 1)
            self.assertIn("boot-lz4-nokpm.img", names[0])
            self.assertNotIn("boot-lz4.img", names)
            self.assertEqual(verified, [("boot-lz4.img", "Image.lz4")])
            self.assertEqual(Path(artifacts[0]).read_bytes(), b"aosp-avb-boot-image")

    def test_missing_aosp_lz4_boot_image_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            builder = self.make_builder(tmp)
            boot_source = Path(tmp) / "kernel_aarch64_dist"
            kernel_source = Path(tmp) / "kernel_aarch64"
            boot_source.mkdir()
            kernel_source.mkdir()
            (kernel_source / "Image.lz4").write_bytes(b"compressed-kernel")
            with self.assertRaisesRegex(RuntimeError, "拒绝用 mkbootimg"):
                builder._stage_aosp_boot_images(boot_source, kernel_source, [])

    def test_android14_discovers_boots_from_kleaf_gki_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            builder = self.make_builder(tmp)
            builder._chdir = lambda _path: None
            builder._run_cmd = lambda *_args, **_kwargs: MagicMock(returncode=0)
            builder.verify_lz4_matches_image = lambda _path: None

            # Create the primary expected location with boot images
            gki_artifacts = builder.work_dir / "bazel-bin/common/kernel_aarch64_gki_artifacts"
            gki_artifacts.mkdir(parents=True)
            (gki_artifacts / "boot-lz4.img").write_bytes(b"fake-boot-lz4")

            captured = []
            builder._stage_aosp_boot_images = (
                lambda boots, kernels, artifacts: captured.append((boots, kernels))
            )

            builder.prepare_boot_images()
            self.assertEqual(
                captured,
                [(
                    gki_artifacts,
                    builder.work_dir / "bazel-bin/common/kernel_aarch64",
                )],
            )

    def test_boot_payload_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            builder = self.make_builder(tmp)
            boot_image = Path(tmp) / "boot-lz4.img"
            kernel_image = Path(tmp) / "Image.lz4"
            boot_image.write_bytes(b"boot")
            kernel_image.write_bytes(b"expected-kernel")

            def fake_run(command, **_kwargs):
                out_arg = next(arg for arg in shlex.split(command) if arg.startswith("--out="))
                unpack_dir = Path(out_arg.split("=", 1)[1])
                (unpack_dir / "kernel").write_bytes(b"different-kernel")
                return MagicMock(returncode=0, stdout="", stderr="")

            builder._run_cmd = fake_run
            with self.assertRaisesRegex(RuntimeError, "不一致"):
                builder._verify_boot_image_kernel(boot_image, kernel_image)


class TestLz4PairVerification(unittest.TestCase):
    def make_builder(self, root, decompressed):
        from kernel_builder import KernelBuilder

        builder = KernelBuilder.__new__(KernelBuilder)
        builder.work_dir = Path(root) / "work"
        builder.work_dir.mkdir()

        def fake_run(command, **_kwargs):
            output = Path(shlex.split(command)[-1])
            output.write_bytes(decompressed)
            return MagicMock(returncode=0, stdout="", stderr="")

        builder._run_cmd = fake_run
        return builder

    def test_matching_lz4_pair_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            source.mkdir()
            (source / "Image").write_bytes(b"same-kernel")
            (source / "Image.lz4").write_bytes(b"compressed")
            self.make_builder(tmp, b"same-kernel").verify_lz4_matches_image(source)

    def test_mismatched_lz4_pair_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            source.mkdir()
            (source / "Image").write_bytes(b"new-kernel")
            (source / "Image.lz4").write_bytes(b"stale-compressed")
            with self.assertRaisesRegex(RuntimeError, "不一致"):
                self.make_builder(tmp, b"old-kernel").verify_lz4_matches_image(source)


class TestAnyKernelNaming(unittest.TestCase):
    def test_real_dot_compression_names_produce_three_zips(self):
        from kernel_builder import KernelBuilder

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            builder = KernelBuilder.__new__(KernelBuilder)
            builder.config = make_config()
            builder.work_dir = root / "work"
            builder.work_dir.mkdir()
            builder.anykernel_dir = root / "AnyKernel3"
            builder.anykernel_dir.mkdir()
            for image_name in ["Image", "Image.lz4", "Image.gz"]:
                (builder.work_dir / image_name).write_bytes(b"kernel")

            def fake_run(command, **_kwargs):
                result = MagicMock(returncode=0, stdout="", stderr="")
                tokens = shlex.split(command)
                if tokens and tokens[0] == "zip":
                    Path(tokens[2]).write_bytes(b"zip")
                return result

            builder._run_cmd = fake_run
            builder._chdir = lambda _path: None
            names = [Path(item).name for item in builder.create_anykernel_zips()]
            self.assertEqual(len(names), 3)
            self.assertTrue(any("AnyKernel3-nokpm.zip" in name for name in names))
            self.assertTrue(any("AnyKernel3-lz4-nokpm.zip" in name for name in names))
            self.assertTrue(any("AnyKernel3-gz-nokpm.zip" in name for name in names))


class TestFinalArtifactStaging(unittest.TestCase):
    def make_builder(self, root):
        from kernel_builder import KernelBuilder

        builder = KernelBuilder.__new__(KernelBuilder)
        builder.config = make_config()
        builder.work_dir = Path(root) / "work"
        builder.work_dir.mkdir()
        builder.final_artifacts_dir = builder.work_dir / "final-artifacts"
        builder._collect_source_provenance = lambda: {"builder": {"commit": "a" * 40}}
        return builder

    def test_stages_only_explicit_artifact_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            builder = self.make_builder(tmp)
            wanted = builder.work_dir / "android14-6.1.157-2025-12-boot-lz4-nokpm.img"
            wanted.write_bytes(b"boot")
            unwanted = builder.work_dir / "boot-lz4.img"
            unwanted.write_bytes(b"ambiguous")

            staged = builder.stage_final_artifacts(
                [str(wanted)], ["common/arch/arm64/configs/gki_defconfig"]
            )
            names = {Path(item).name for item in staged}
            self.assertIn(wanted.name, names)
            self.assertNotIn(unwanted.name, names)
            self.assertTrue(any(name.endswith("-build-manifest.json") for name in names))
            self.assertTrue(any(name.endswith("-SHA256SUMS.txt") for name in names))

            manifest_path = next(Path(item) for item in staged if item.endswith(".json"))
            manifest = json.loads(manifest_path.read_text())
            self.assertEqual(manifest["manifest_version"], 2)
            self.assertEqual(manifest["build_flavor"], BUILD_FLAVOR)
            self.assertFalse(manifest["no_kpm_invariant"]["config_kpm_enabled"])
            self.assertFalse(
                manifest["boot_image_policy"]["android13_plus"]["manual_repacking_allowed"]
            )
            self.assertTrue(
                manifest["sucompat_boundary"]["android14_6_1_struct_filename_abi_verified"]
            )
            self.assertIn(wanted.name, manifest["artifacts"])
            self.assertEqual(
                manifest["artifacts"][wanted.name]["sha256"],
                hashlib.sha256(b"boot").hexdigest(),
            )

            checksums_path = next(Path(item) for item in staged if item.endswith("SHA256SUMS.txt"))
            self.assertIn(wanted.name, checksums_path.read_text())

    def test_rejects_ambiguous_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            builder = self.make_builder(tmp)
            ambiguous = builder.work_dir / "boot-lz4.img"
            ambiguous.write_bytes(b"boot")
            with self.assertRaisesRegex(RuntimeError, "未标记"):
                builder.stage_final_artifacts([str(ambiguous)], ["gki_defconfig"])


class TestWorkflowArtifactBoundary(unittest.TestCase):
    def test_workflows_publish_only_final_artifacts(self):
        repo_root = Path(__file__).resolve().parents[4]
        for workflow_name in ["kernel-build.yml", "build-kernels.yml"]:
            with self.subTest(workflow=workflow_name):
                text = (repo_root / ".github/workflows" / workflow_name).read_text()
                self.assertIn("*/final-artifacts/*", text)
                self.assertNotIn('-name "*.img"', text)
                self.assertNotIn('-name "*.zip"', text)
                self.assertNotIn("use_kpm", text.lower())
                self.assertNotIn("kpm_experimental", text.lower())

    def test_pixel8_6157_target_is_in_matrix(self):
        import build

        self.assertIn(
            {"sub_level": "157", "os_patch_level": "2025-12"},
            build.DEFAULT_BUILD_MATRIX["android14-6.1"],
        )


class TestSupportingTools(unittest.TestCase):
    def test_git_provenance_records_builder_commit(self):
        from kernel_builder import KernelBuilder

        repo_root = Path(__file__).resolve().parents[4]
        provenance = KernelBuilder._git_provenance(repo_root)
        self.assertIsNotNone(provenance)
        self.assertRegex(provenance["commit"], r"^[0-9a-f]{40}$")

    def test_release_filter_includes_manifest_and_checksums(self):
        from extract_artifacts import is_release_file

        self.assertTrue(is_release_file("android14-6.1-nokpm-build-manifest.json"))
        self.assertTrue(is_release_file("android14-6.1-nokpm-SHA256SUMS.txt"))

    def test_telegram_message_identifies_no_kpm_branch(self):
        from telegram_notify import build_single_notify_message

        message = build_single_notify_message(
            "android14", "6.1", "157", "2025-12", "Stable", False
        )
        self.assertIn("no-KPM", message)


if __name__ == "__main__":
    unittest.main(verbosity=2)
