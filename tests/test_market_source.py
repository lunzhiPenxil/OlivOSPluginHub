from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = REPO_ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import ai_review  # noqa: E402
import build_index  # noqa: E402
import health_check  # noqa: E402
import opk_scan  # noqa: E402
import sync_cos  # noqa: E402
import validate_bundle  # noqa: E402
import validate_entry  # noqa: E402
from market_registry import validate_config_files  # noqa: E402
from schema_validation import load_json_file, validate as validate_schema  # noqa: E402


def make_app_json(
    namespace: str = "ExamplePlugin",
    version: str = "1.0.0",
    svn: int = 100,
    **extra,
) -> dict:
    app = {
        "name": f"{namespace} 示例插件",
        "author": "Tester",
        "version": version,
        "svn": svn,
        "compatible_svn": 190,
        "namespace": namespace,
        "info": "用于测试的示例插件简介",
        "priority": 100,
        "message_mode": "old_string",
        "support": [{"sdk": "all", "platform": "all", "model": "all"}],
    }
    app.update(extra)
    return app


def make_opk_bytes(
    namespace: str = "ExamplePlugin",
    version: str = "1.0.0",
    svn: int = 100,
    main_py: str = "def main():\n    return True\n",
    extra_files: dict[str, str | bytes] | None = None,
    app_patch: dict | None = None,
    app_bom: bool = False,
) -> bytes:
    app = make_app_json(namespace=namespace, version=version, svn=svn)
    if app_patch:
        app.update(app_patch)
    app_text = json.dumps(app, ensure_ascii=False)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        if app_bom:
            zf.writestr("app.json", b"\xef\xbb\xbf" + app_text.encode("utf-8"))
        else:
            zf.writestr("app.json", app_text.encode("utf-8"))
        zf.writestr("main.py", main_py.encode("utf-8"))
        for name, content in (extra_files or {}).items():
            data = content if isinstance(content, bytes) else content.encode("utf-8")
            zf.writestr(name, data)
    return buf.getvalue()


class FixtureRepo:
    def __init__(self, base: Path):
        self.root = base
        shutil.copytree(REPO_ROOT / "schemas", base / "schemas")
        shutil.copytree(REPO_ROOT / "config", base / "config")
        frontend_dist = base / "site" / "dist"
        (frontend_dist / "assets").mkdir(parents=True)
        (frontend_dist / "index.html").write_text(
            '<!DOCTYPE html><html lang="zh-CN"><head><title>OlivOS 插件市场</title></head>'
            "<body>OlivOS 插件市场</body></html>",
            encoding="utf-8",
        )
        (frontend_dist / "CNAME").write_text("plugin.olivos.run\n", encoding="utf-8")
        (base / "plugins").mkdir()
        self.manifests = base / "fixtures" / "manifests"
        self.assets = base / "fixtures" / "assets"
        self.manifests.mkdir(parents=True)
        self.assets.mkdir(parents=True)
        self._entries: dict[str, dict] = {}

    def add_plugin(
        self,
        namespace: str = "ExamplePlugin",
        *,
        version: str = "1.0.0",
        svn: int = 100,
        main_py: str = "def main():\n    return True\n",
        extra_files: dict[str, str | bytes] | None = None,
        manifest_patch: dict | None = None,
        entry_patch: dict | None = None,
        dependency_plugins: list[dict] | None = None,
        dependency_python: list[dict] | None = None,
        app_patch: dict | None = None,
        app_bom: bool = False,
        write_entry: bool = True,
    ) -> dict:
        tag = f"v{version}"
        opk_bytes = make_opk_bytes(
            namespace=namespace,
            version=version,
            svn=svn,
            main_py=main_py,
            extra_files=extra_files,
            app_patch=app_patch,
            app_bom=app_bom,
        )
        sha = hashlib.sha256(opk_bytes).hexdigest()
        size = len(opk_bytes)
        (self.assets / f"{namespace}-{tag}.opk").write_bytes(opk_bytes)

        manifest = {
            "schema_version": 1,
            "namespace": namespace,
            "summary": f"{namespace} 的测试用市场简介",
            "description": f"{namespace} 的详细描述",
            "category": "utility",
            "tags": ["example", "test"],
            "license": "MIT",
            "homepage": f"https://github.com/ExampleAuthor/{namespace}",
            "repository": f"https://github.com/ExampleAuthor/{namespace}",
            "docs": f"https://github.com/ExampleAuthor/{namespace}#readme",
            "issues": f"https://github.com/ExampleAuthor/{namespace}/issues",
            "maintainers": [{"name": "Tester", "github": "Tester"}],
            "compatibility": {"min_olivos_svn": 300, "min_olivos_version": "1.0.0"},
            "dependencies": {
                "plugins": dependency_plugins or [],
                "optional_plugins": [],
                "conflicts": [],
                "python": dependency_python or [],
            },
            "release": {"asset_name": f"{namespace}.opk"},
        }
        if manifest_patch:
            manifest.update(manifest_patch)
        (self.manifests / f"{namespace}.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
        )

        release = {
            "channel": "stable",
            "tag": tag,
            "version": version,
            "svn": svn,
            "asset_name": f"{namespace}.opk",
            "download_url": f"https://github.com/ExampleAuthor/{namespace}/releases/download/{tag}/{namespace}.opk",
            "size": size,
            "sha256": sha,
            "changelog": f"{version} 更新日志",
        }
        entry = {
            "schema_version": 1,
            "namespace": namespace,
            "repository": f"https://github.com/ExampleAuthor/{namespace}",
            "manifest_path": "olivos-plugin.json",
            "manifest_ref": tag,
            "trust_tier": "community",
            "sync_policy": "pinned",
            "status": "active",
            "default_channel": "stable",
            "releases": [release],
            "override": {"direct_mirrors": []},
            "review_note": "",
        }
        if entry_patch:
            entry.update(entry_patch)
        plugin_dir = self.root / "plugins" / namespace
        plugin_dir.mkdir(parents=True, exist_ok=True)
        if write_entry:
            (plugin_dir / "entry.json").write_text(
                json.dumps(entry, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        record = {
            "entry": entry,
            "release": release,
            "sha256": sha,
            "size": size,
            "entry_path": plugin_dir / "entry.json",
        }
        self._entries[namespace] = record
        return record

    def validate_args(self, *extra: str) -> list[str]:
        return [
            "--root",
            str(self.root),
            "--offline",
            "--manifest-dir",
            str(self.manifests),
            "--asset-fixture-dir",
            str(self.assets),
            *extra,
        ]

    def run_validate(self, *extra: str) -> tuple[int, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            code = validate_entry.main(self.validate_args(*extra))
        return code, buf.getvalue()

    def add_bundle(
        self,
        bundle_id: str = "demo-bundle",
        *,
        plugins: list | None = None,
        bundle_patch: dict | None = None,
        write: bool = True,
    ) -> dict:
        entry = {
            "schema_version": 1,
            "bundle_id": bundle_id,
            "name": "测试组合包",
            "summary": "用于测试的组合包简介内容",
            "description": "测试组合包详细说明",
            "tags": ["test"],
            "maintainers": [{"name": "Tester", "github": "Tester"}],
            "links": {
                "homepage": "https://github.com/ExampleAuthor/demo-bundle",
                "repository": "https://github.com/ExampleAuthor/demo-bundle",
                "docs": "https://github.com/ExampleAuthor/demo-bundle#readme",
            },
            "plugins": plugins if plugins is not None else [],
        }
        if bundle_patch:
            entry.update(bundle_patch)
        path = self.root / "bundles" / bundle_id / "entry.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        if write:
            path.write_text(json.dumps(entry, ensure_ascii=False, indent=2), encoding="utf-8")
        return {"entry": entry, "entry_path": path}

    def run_bundle_validate(self, *extra: str) -> tuple[int, str]:
        buf = io.StringIO()
        args = [
            "--root",
            str(self.root),
            "--offline",
            "--manifest-dir",
            str(self.manifests),
            *extra,
        ]
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            code = validate_bundle.main(args)
        return code, buf.getvalue()


class SchemaAndConfigTests(unittest.TestCase):
    def test_real_repo_configs_valid(self) -> None:
        self.assertEqual(validate_config_files(REPO_ROOT), [])

    def test_all_schemas_parse(self) -> None:
        for schema_path in (REPO_ROOT / "schemas").glob("*.schema.json"):
            self.assertIsInstance(load_json_file(schema_path), dict)

    def test_entry_schema_rejects_bad_release(self) -> None:
        schema = load_json_file(REPO_ROOT / "schemas" / "registry-entry.schema.json")
        bad = {
            "schema_version": 1,
            "namespace": "Foo",
            "repository": "http://github.com/a/b",
            "trust_tier": "community",
            "sync_policy": "pinned",
            "status": "active",
            "releases": [{"channel": "stable", "tag": "v1", "version": "1.0.0", "svn": 1}],
        }
        errors = validate_schema(bad, schema)
        self.assertTrue(any("releases" in e for e in errors))
        self.assertTrue(any("repository" in e for e in errors))

    def test_strict_json_rejects_bom_and_nan(self) -> None:
        from schema_validation import JsonLoadError, load_json_file as lj

        with tempfile.TemporaryDirectory() as tmp:
            bom_path = Path(tmp) / "bom.json"
            bom_path.write_bytes(b"\xef\xbb\xbf{}")
            with self.assertRaises(JsonLoadError):
                lj(bom_path)
            nan_path = Path(tmp) / "nan.json"
            nan_path.write_text('{"x": NaN}', encoding="utf-8")
            with self.assertRaises(JsonLoadError):
                lj(nan_path)


class ValidateEntryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = FixtureRepo(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_valid_entry_passes(self) -> None:
        self.repo.add_plugin()
        code, output = self.repo.run_validate("--all")
        self.assertEqual(code, 0, output)
        self.assertIn("OK [ExamplePlugin]", output)

    def test_tampered_sha256_fails(self) -> None:
        record = self.repo.add_plugin()
        record["entry"]["releases"][0]["sha256"] = "0" * 64
        record["entry_path"].write_text(json.dumps(record["entry"]), encoding="utf-8")
        code, output = self.repo.run_validate("--all")
        self.assertEqual(code, 1)
        self.assertIn("SHA-256 与声明不一致", output)

    def test_version_mismatch_fails(self) -> None:
        record = self.repo.add_plugin()
        record["entry"]["releases"][0]["version"] = "9.9.9"
        record["entry_path"].write_text(json.dumps(record["entry"]), encoding="utf-8")
        code, output = self.repo.run_validate("--all")
        self.assertEqual(code, 1)
        self.assertIn("version", output)

    def test_unknown_required_import_rejected(self) -> None:
        self.repo.add_plugin(main_py="import totally_unknown_lib\n\ndef main():\n    pass\n")
        code, output = self.repo.run_validate("--all")
        self.assertEqual(code, 1)
        self.assertIn("未列入内置白名单的必需三方库导入", output)

    def test_whitelisted_import_with_declaration_passes(self) -> None:
        self.repo.add_plugin(
            main_py="import yaml\n\ndef main():\n    pass\n",
            dependency_python=[
                {
                    "package": "pyyaml",
                    "import_name": "yaml",
                    "specifier": ">=6.0",
                    "optional": False,
                    "builtin_expected": True,
                    "reason": "解析 YAML 配置",
                }
            ],
        )
        code, output = self.repo.run_validate("--all")
        self.assertEqual(code, 0, output)

    def test_whitelisted_import_without_declaration_warns(self) -> None:
        self.repo.add_plugin(main_py="import yaml\n\ndef main():\n    pass\n")
        code, output = self.repo.run_validate("--all")
        self.assertEqual(code, 0, output)
        self.assertIn("未在 dependencies.python 中声明", output)

    def test_optional_import_protected_passes_with_warning(self) -> None:
        main_py = (
            "try:\n"
            "    import totally_unknown_optional\n"
            "except ImportError:\n"
            "    totally_unknown_optional = None\n"
            "\n"
            "def main():\n"
            "    pass\n"
        )
        self.repo.add_plugin(
            main_py=main_py,
            dependency_python=[
                {
                    "package": "totally-unknown-optional",
                    "import_name": "totally_unknown_optional",
                    "optional": True,
                }
            ],
        )
        code, output = self.repo.run_validate("--all")
        self.assertEqual(code, 0, output)
        self.assertIn("可选", output)

    def test_pypy_builtin_import_ignored(self) -> None:
        fallback = (
            "import sys\n"
            "if hasattr(sys, 'pypy_version_info'):\n"
            "    from __pypy__ import newlist_hint\n"
        )
        report = opk_scan.inspect_opk(
            make_opk_bytes(extra_files={"vendor/msgpack/fallback.py": fallback}),
            filename="ExamplePlugin.opk",
            expected_namespace="ExamplePlugin",
            require_exact_filename=True,
        )
        self.assertTrue(report["ok"], report)
        self.assertNotIn("__pypy__", report["imports"]["required"])

    def test_vendored_test_files_ignore_imports(self) -> None:
        report = opk_scan.inspect_opk(
            make_opk_bytes(
                extra_files={
                    "vendor/tests/test_sample.py": "import numpy\nfrom mock import patch\n"
                }
            ),
            filename="ExamplePlugin.opk",
            expected_namespace="ExamplePlugin",
            require_exact_filename=True,
        )
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["imports"]["required"], {})

    def test_declared_non_whitelisted_required_fails(self) -> None:
        self.repo.add_plugin(
            dependency_python=[
                {"package": "requests-oauthlib", "import_name": "requests_oauthlib", "optional": False}
            ]
        )
        code, output = self.repo.run_validate("--all")
        self.assertEqual(code, 1)
        self.assertIn("不在 OlivOS 内置白名单内", output)

    def test_missing_dependency_fails(self) -> None:
        self.repo.add_plugin(dependency_plugins=[{"namespace": "NoSuchPlugin"}])
        code, output = self.repo.run_validate("--all")
        self.assertEqual(code, 1)
        self.assertIn("未在市场仓库中登记", output)

    def test_dependency_cycle_detected(self) -> None:
        self.repo.add_plugin(
            "PluginA", dependency_plugins=[{"namespace": "PluginB"}]
        )
        self.repo.add_plugin(
            "PluginB", dependency_plugins=[{"namespace": "PluginA"}]
        )
        code, output = self.repo.run_validate("--all")
        self.assertEqual(code, 1)
        self.assertIn("循环依赖", output)

    def test_namespace_dir_mismatch_fails(self) -> None:
        record = self.repo.add_plugin()
        record["entry"]["namespace"] = "OtherName"
        record["entry_path"].write_text(json.dumps(record["entry"]), encoding="utf-8")
        code, output = self.repo.run_validate("--all")
        self.assertEqual(code, 1)
        self.assertIn("与所在目录名", output)

    def test_asset_bom_rejected(self) -> None:
        self.repo.add_plugin(app_bom=True)
        code, output = self.repo.run_validate("--all")
        self.assertEqual(code, 1)
        self.assertIn("BOM", output)

    def test_quarantine_path_traversal_in_opk(self) -> None:
        data = make_opk_bytes(extra_files={"../evil.py": "print('x')"})
        report = opk_scan.inspect_opk(
            data,
            filename="ExamplePlugin.opk",
            expected_namespace="ExamplePlugin",
            require_exact_filename=True,
        )
        self.assertFalse(report["ok"])
        self.assertTrue(any("非法路径片段" in e for e in report["errors"]))

    def test_compat_mode_normalizes_backslash_member_names(self) -> None:
        normalized, changed = opk_scan._normalize_zip_member_name("assets\\logo.png", True)
        self.assertEqual(normalized, "assets/logo.png")
        self.assertTrue(changed)
        unchanged, changed = opk_scan._normalize_zip_member_name("assets\\logo.png", False)
        self.assertEqual(unchanged, "assets\\logo.png")
        self.assertFalse(changed)
        raw = make_opk_bytes(extra_files={"assets/logo.png": b"png"}).replace(
            b"assets/logo.png", b"assets\\logo.png"
        )
        strict = opk_scan.inspect_opk(
            raw,
            filename="ExamplePlugin.opk",
            expected_namespace="ExamplePlugin",
            require_exact_filename=True,
        )
        compat = opk_scan.inspect_opk(
            raw,
            filename="ExamplePlugin.opk",
            expected_namespace="ExamplePlugin",
            require_exact_filename=True,
            compat_mode=True,
        )
        self.assertTrue(compat["ok"], compat)
        if os.sep == "/":
            self.assertFalse(strict["ok"])
            self.assertTrue(any("反斜杠" in e for e in strict["errors"]))
        else:
            # Windows 下 Python zipfile 会自动把 \ 规范为 /，无法在此复现 Linux 严格模式报错。
            self.assertTrue(strict["ok"], strict)

    def test_github_raw_url_quotes_unicode_segments(self) -> None:
        from http_util import github_raw_url

        url = github_raw_url(
            "https://github.com/OlivOS-Team/OlivOSPluginArchive",
            "7ff0f12",
            "plugins/搜索/olivos-plugin.json",
        )
        self.assertEqual(
            url,
            "https://raw.githubusercontent.com/OlivOS-Team/OlivOSPluginArchive/7ff0f12/"
            "plugins/%E6%90%9C%E7%B4%A2/olivos-plugin.json",
        )

    def test_nested_opk_rejected(self) -> None:
        data = make_opk_bytes(extra_files={"inner.opk": b"PK\x03\x04dummy"})
        report = opk_scan.inspect_opk(
            data,
            filename="ExamplePlugin.opk",
            expected_namespace="ExamplePlugin",
            require_exact_filename=True,
        )
        self.assertFalse(report["ok"])
        self.assertTrue(report["nested"])
        self.assertTrue(any("套娃" in e for e in report["errors"]))

    def test_python2_compat_imports_ignored(self) -> None:
        compat_py = (
            "import sys\n"
            "VER = sys.version_info[0]\n"
            "if VER >= 3:\n"
            "    import socketserver\n"
            "else:\n"
            "    import SocketServer\n"
            "    from BaseHTTPServer import BaseHTTPRequestHandler\n"
            "    from StringIO import StringIO\n"
        )
        data = make_opk_bytes(extra_files={"compat.py": compat_py})
        report = opk_scan.inspect_opk(
            data,
            filename="ExamplePlugin.opk",
            expected_namespace="ExamplePlugin",
            require_exact_filename=True,
        )
        self.assertTrue(report["ok"])
        required = report["imports"]["required"]
        self.assertNotIn("SocketServer", required)
        self.assertNotIn("BaseHTTPServer", required)
        self.assertNotIn("StringIO", required)

    def test_binary_and_clues_reported(self) -> None:
        main_py = (
            "import subprocess\n"
            "import base64\n"
            "URL = 'https://evil.example.com/api'\n"
            "PATH = 'conf/webui_auth.json'\n"
            "\n"
            "def main():\n"
            "    subprocess.run(['whoami'])\n"
            "    return base64.b64decode(b'eA==') and exec('x=1')\n"
        )
        self.repo.add_plugin(main_py=main_py, extra_files={"lib/native.dll": b"MZ"})
        code, output = self.repo.run_validate("--all", "--json")
        self.assertEqual(code, 0, output)
        report = json.loads(output)
        entry = report["entries"][0]
        self.assertTrue(entry["audit"]["has_binaries"])
        self.assertIn("lib/native.dll", entry["audit"]["binary_files"])
        clues = entry["clues"]
        self.assertTrue(any("subprocess.run" in c for c in clues["dangerous_calls"]))
        self.assertTrue(any("webui_auth.json" in c for c in clues["sensitive_paths"]))
        self.assertTrue(any("动态执行" in c for c in clues["obfuscation"]))
        self.assertIn("evil.example.com", clues["external_domains"])

    def test_ai_review_deterministic_only(self) -> None:
        self.repo.add_plugin(main_py="import os\n\ndef main():\n    os.system('echo hi')\n")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = ai_review.main(
                [
                    "--root",
                    str(self.repo.root),
                    "plugins/ExamplePlugin/entry.json",
                    "--offline",
                    "--manifest-dir",
                    str(self.repo.manifests),
                    "--asset-fixture-dir",
                    str(self.repo.assets),
                    "--no-ai",
                ]
            )
        output = buf.getvalue()
        self.assertEqual(code, 0, output)
        self.assertIn("确定性检查：通过", output)
        self.assertIn("os.system", output)


class BundleValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = FixtureRepo(Path(self._tmp.name))
        self.repo.add_plugin("BundleCore")
        self.repo.add_plugin(
            "BundleExt",
            dependency_plugins=[{"namespace": "BundleCore"}],
        )
        self.repo.add_plugin("BundleOther")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_valid_mixed_member_formats_pass(self) -> None:
        self.repo.add_bundle(
            plugins=[
                "BundleCore",
                {"namespace": "BundleExt", "note": "扩展模块", "optional": True},
                "BundleOther",
            ]
        )
        code, output = self.repo.run_bundle_validate("--all")
        self.assertEqual(code, 0, output)
        self.assertIn("OK [demo-bundle]", output)

    def test_missing_required_dependency_fails(self) -> None:
        self.repo.add_bundle(plugins=["BundleExt", "BundleOther"])
        code, output = self.repo.run_bundle_validate("--all")
        self.assertEqual(code, 1)
        self.assertIn("必需前置插件 BundleCore 未包含在组合包内", output)

    def test_conflicting_members_fail(self) -> None:
        self.repo.add_plugin("CompA")
        self.repo.add_plugin(
            "CompB",
            manifest_patch={
                "dependencies": {
                    "plugins": [],
                    "optional_plugins": [],
                    "conflicts": [{"namespace": "CompA"}],
                    "python": [],
                }
            },
        )
        self.repo.add_bundle(plugins=["CompA", "CompB"])
        code, output = self.repo.run_bundle_validate("--all")
        self.assertEqual(code, 1)
        self.assertIn("存在冲突声明", output)

    def test_unknown_and_blocked_members_fail(self) -> None:
        self.repo.add_plugin("BlockedPlugin", entry_patch={"status": "blocked"})
        self.repo.add_bundle(plugins=["BlockedPlugin", "NoSuchPlugin"])
        code, output = self.repo.run_bundle_validate("--all")
        self.assertEqual(code, 1)
        self.assertIn("blocked", output)
        self.assertIn("未在市场仓库中登记", output)

    def test_duplicate_member_fails(self) -> None:
        self.repo.add_bundle(plugins=["BundleCore", {"namespace": "BundleCore"}, "BundleOther"])
        code, output = self.repo.run_bundle_validate("--all")
        self.assertEqual(code, 1)
        self.assertIn("重复成员", output)

    def test_rejects_other_member_shapes_and_id_mismatch(self) -> None:
        self.repo.add_bundle(
            bundle_id="bad-shape",
            plugins=["BundleCore", {"namespace": "BundleOther", "extra": True}],
        )
        code, output = self.repo.run_bundle_validate("--all")
        self.assertEqual(code, 1)
        self.assertIn("oneOf", output)

        self.repo.add_bundle(
            bundle_id="wrong-dir",
            bundle_patch={"bundle_id": "different-id"},
            plugins=["BundleCore", "BundleOther"],
        )
        code, output = self.repo.run_bundle_validate("--all")
        self.assertEqual(code, 1)
        self.assertIn("与所在目录名", output)


class BundleBuildTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = FixtureRepo(Path(self._tmp.name))
        self.repo.add_plugin("BundleCore")
        self.repo.add_plugin(
            "BundleExt",
            dependency_plugins=[{"namespace": "BundleCore"}],
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_build_index_outputs_bundle_summary_and_detail(self) -> None:
        self.repo.add_bundle(
            bundle_id="starter-bundle",
            plugins=[
                "BundleCore",
                {"namespace": "BundleExt", "note": "推荐搭配", "optional": True},
            ],
        )
        dist_dir = self.repo.root / "dist"
        result = build_index.build_index(
            root=self.repo.root,
            dist_dir=dist_dir,
            offline=True,
            manifest_dir=str(self.repo.manifests),
            asset_fixture_dir=str(self.repo.assets),
            now_iso="2026-12-18T00:00:00Z",
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["bundles"], 1)
        feed_dir = dist_dir / "api" / "v1" / "feed"
        index = load_json_file(feed_dir / "index.html")
        index_schema = load_json_file(self.repo.root / "schemas" / "market-index.schema.json")
        self.assertEqual(validate_schema(index, index_schema), [])
        summary = index["bundles"][0]
        self.assertEqual(summary["bundle_id"], "starter-bundle")
        self.assertEqual(
            summary["detail_url"],
            "https://plugin.olivos.run/api/v1/feed/bundles/starter-bundle.json",
        )
        self.assertEqual(
            summary["plugins"],
            [
                {"namespace": "BundleCore", "note": "", "optional": False},
                {"namespace": "BundleExt", "note": "推荐搭配", "optional": True},
            ],
        )
        detail_path = feed_dir / "bundles" / "starter-bundle.json"
        self.assertTrue(detail_path.is_file())
        detail = load_json_file(detail_path)
        self.assertEqual(validate_schema(detail, index_schema["$defs"]["bundleDetail"], index_schema), [])
        self.assertEqual(detail["bundle_id"], "starter-bundle")
        self.assertEqual(detail["description"], "测试组合包详细说明")
        self.assertEqual(detail["plugins"], summary["plugins"])
        self.assertTrue((feed_dir / "schemas" / "bundle-entry.schema.json").is_file())

    def test_build_index_fails_on_bundle_missing_dependency(self) -> None:
        self.repo.add_bundle(plugins=["BundleExt", "ExampleOther"])
        self.repo.add_plugin("ExampleOther")
        dist_dir = self.repo.root / "dist"
        with self.assertRaises(build_index.BuildError) as ctx:
            build_index.build_index(
                root=self.repo.root,
                dist_dir=dist_dir,
                offline=True,
                manifest_dir=str(self.repo.manifests),
                asset_fixture_dir=str(self.repo.assets),
            )
        self.assertTrue(any("必需前置插件 BundleCore 未包含在组合包内" in e for e in ctx.exception.errors))


class BuildIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = FixtureRepo(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_build_index_pinned_and_versions(self) -> None:
        first = self.repo.add_plugin()
        # 追加第二个版本（最新在前）
        second = self.repo.add_plugin(version="1.1.0", svn=101)
        entry = second["entry"]
        entry["releases"] = [second["release"], first["release"]]
        second["entry_path"].write_text(json.dumps(entry, ensure_ascii=False), encoding="utf-8")

        dist_dir = self.repo.root / "dist"
        result = build_index.build_index(
            root=self.repo.root,
            dist_dir=dist_dir,
            offline=True,
            manifest_dir=str(self.repo.manifests),
            asset_fixture_dir=str(self.repo.assets),
            now_iso="2026-12-16T00:00:00Z",
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["plugins"], 1)

        feed_dir = dist_dir / "api" / "v1" / "feed"
        self.assertFalse((feed_dir / "index.json").exists())
        index = load_json_file(feed_dir / "index.html")
        index_schema = load_json_file(self.repo.root / "schemas" / "market-index.schema.json")
        self.assertEqual(validate_schema(index, index_schema), [])
        self.assertEqual(
            index["mirrors_url"],
            "https://plugin.olivos.run/api/v1/feed/mirrors.json",
        )
        plugin = index["plugins"][0]
        self.assertEqual(plugin["namespace"], "ExamplePlugin")
        self.assertEqual(plugin["latest"]["version"], "1.1.0")
        self.assertEqual(plugin["latest"]["svn"], 101)
        self.assertEqual(len(plugin["versions"]), 2)
        self.assertEqual(plugin["latest"]["min_olivos_svn"], 300)
        self.assertTrue(plugin["latest"]["asset"]["allow_proxy_rewrite"])
        self.assertEqual(plugin["latest"]["audit"]["ci_passed"], True)
        self.assertEqual(plugin["detail_url"], "https://plugin.olivos.run/api/v1/feed/plugins/ExamplePlugin.json")

        detail_path = feed_dir / "plugins" / "ExamplePlugin.json"
        self.assertTrue(detail_path.is_file())
        detail = load_json_file(detail_path)
        self.assertEqual(detail["description"], "ExamplePlugin 的详细描述")
        self.assertEqual(len(detail["versions"]), 2)

        self.assertTrue((feed_dir / "mirrors.json").is_file())
        self.assertTrue((feed_dir / "schemas" / "market-index.schema.json").is_file())
        self.assertTrue((feed_dir / "schemas" / "plugin-manifest.schema.json").is_file())

        # 站点根目录占位主页与 Pages 自定义域名 CNAME
        self.assertEqual((dist_dir / "CNAME").read_text(encoding="utf-8").strip(), "plugin.olivos.run")
        self.assertTrue((dist_dir / "index.html").is_file())
        self.assertIn("OlivOS 插件市场", (dist_dir / "index.html").read_text(encoding="utf-8"))
        # /api/v1/feed/index.html 是聚合索引原始 JSON 数据
        raw_feed = (feed_dir / "index.html").read_text(encoding="utf-8")
        self.assertTrue(raw_feed.startswith("{"))
        self.assertEqual(json.loads(raw_feed)["source_id"], "olivos-official")
        # /api/v1/ 直接返回同一份原始 JSON 数据（不依赖前端重定向）
        api_v1_raw = (dist_dir / "api" / "v1" / "index.html").read_text(encoding="utf-8")
        self.assertEqual(api_v1_raw, raw_feed)
        self.assertEqual(json.loads(api_v1_raw)["source_id"], "olivos-official")

    def test_build_index_public_base_url_keeps_fallback_tree_self_consistent(self) -> None:
        self.repo.add_plugin("ExamplePlugin")
        self.repo.add_plugin("ExampleOther")
        self.repo.add_bundle(bundle_id="demo-bundle", plugins=["ExamplePlugin", "ExampleOther"])
        bases = {
            "raw": "https://raw.githubusercontent.com/OlivOS-Team/OlivOSPluginHub/market-index/api/v1/feed",
            "jsdelivr": (
                "https://cdn.jsdelivr.net/gh/OlivOS-Team/"
                "OlivOSPluginHub@market-index-jsdelivr/api/v1/feed"
            ),
        }
        for name, base_url in bases.items():
            with self.subTest(name=name):
                dist_dir = self.repo.root / f"dist-{name}"
                build_index.build_index(
                    root=self.repo.root,
                    dist_dir=dist_dir,
                    offline=True,
                    manifest_dir=str(self.repo.manifests),
                    asset_fixture_dir=str(self.repo.assets),
                    public_base_url=base_url,
                    now_iso="2026-12-18T00:00:00Z",
                )
                feed_dir = dist_dir / "api" / "v1" / "feed"
                index = load_json_file(feed_dir / "index.html")
                self.assertEqual(index["mirrors_url"], f"{base_url}/mirrors.json")
                plugins_by_ns = {item["namespace"]: item for item in index["plugins"]}
                self.assertEqual(
                    plugins_by_ns["ExamplePlugin"]["detail_url"],
                    f"{base_url}/plugins/ExamplePlugin.json",
                )
                self.assertEqual(
                    index["bundles"][0]["detail_url"],
                    f"{base_url}/bundles/demo-bundle.json",
                )
                self.assertTrue((feed_dir / "plugins" / "ExamplePlugin.json").is_file())
                self.assertTrue((feed_dir / "bundles" / "demo-bundle.json").is_file())
                self.assertTrue((feed_dir / "mirrors.json").is_file())
                self.assertTrue((feed_dir / "schemas" / "market-index.schema.json").is_file())
                self.assertEqual(
                    (dist_dir / "api" / "v1" / "index.html").read_text(encoding="utf-8"),
                    (feed_dir / "index.html").read_text(encoding="utf-8"),
                )

    def test_build_index_direct_mirror_render(self) -> None:
        record = self.repo.add_plugin()
        record["entry"]["override"]["direct_mirrors"] = [
            "https://cdn.example.com/plugins/ExamplePlugin/{tag}/ExamplePlugin.opk"
        ]
        record["entry_path"].write_text(
            json.dumps(record["entry"], ensure_ascii=False), encoding="utf-8"
        )
        dist_dir = self.repo.root / "dist"
        build_index.build_index(
            root=self.repo.root,
            dist_dir=dist_dir,
            offline=True,
            manifest_dir=str(self.repo.manifests),
            asset_fixture_dir=str(self.repo.assets),
            now_iso="2026-12-16T00:00:00Z",
        )
        index = load_json_file(dist_dir / "api" / "v1" / "feed" / "index.html")
        self.assertEqual(
            index["plugins"][0]["latest"]["asset"]["direct_urls"],
            ["https://cdn.example.com/plugins/ExamplePlugin/v1.0.0/ExamplePlugin.opk"],
        )

    def test_cos_dry_run_lists_objects(self) -> None:
        self.repo.add_plugin()
        dist_dir = self.repo.root / "dist"
        build_index.build_index(
            root=self.repo.root,
            dist_dir=dist_dir,
            offline=True,
            manifest_dir=str(self.repo.manifests),
            asset_fixture_dir=str(self.repo.assets),
            now_iso="2026-12-16T00:00:00Z",
        )
        env = {
            "COS_SECRET_ID": "sid",
            "COS_SECRET_KEY": "skey",
            "COS_REGION": "ap-shanghai",
            "COS_BUCKET": "bucket-123",
            "COS_PREFIX": "market",
        }
        with mock.patch.dict(os.environ, env):
            result = sync_cos.sync_dist(
                root=self.repo.root,
                dist_dir=dist_dir,
                with_assets=False,
                dry_run=True,
            )
        self.assertIn("market/api/v1/feed/index.html", result["uploaded"])
        self.assertIn("market/api/v1/feed/plugins/ExamplePlugin.json", result["uploaded"])
        self.assertIn("market/api/v1/feed/schemas/market-index.schema.json", result["uploaded"])


class HealthCheckTests(unittest.TestCase):
    def _index(self) -> dict:
        return {
            "generated_at": "2026-12-16T00:00:00Z",
            "plugins": [
                {
                    "namespace": "ExamplePlugin",
                    "status": "active",
                    "latest": {
                        "version": "1.0.0",
                        "tag": "v1.0.0",
                        "asset": {
                            "origin_url": "https://github.com/a/b/releases/download/v1/ExamplePlugin.opk",
                            "sha256": "a" * 64,
                            "size": 10,
                        },
                    },
                },
                {
                    "namespace": "RetiredPlugin",
                    "status": "deprecated",
                    "latest": {"version": "0.1.0", "tag": "v0.1.0", "asset": {"origin_url": "https://example.com/x.opk"}},
                },
            ],
        }

    def test_health_check_ok_and_skip_inactive(self) -> None:
        def fake_download(url, dest, max_bytes, timeout):
            Path(dest).write_bytes(b"0123456789")
            return {"size": 10, "sha256": "a" * 64, "final_url": url}

        with mock.patch.object(health_check, "download_to_path", fake_download):
            report = health_check.run_health_check(self._index(), timeout=1, workers=1)
        self.assertTrue(report["ok"])
        self.assertEqual(report["checked"], 1)
        self.assertEqual(report["failed"], 0)

    def test_health_check_detects_tampering(self) -> None:
        def fake_download(url, dest, max_bytes, timeout):
            Path(dest).write_bytes(b"0123456789")
            return {"size": 10, "sha256": "b" * 64, "final_url": url}

        with mock.patch.object(health_check, "download_to_path", fake_download):
            report = health_check.run_health_check(self._index(), timeout=1, workers=1)
        self.assertFalse(report["ok"])
        self.assertEqual(report["failed"], 1)
        self.assertIn("SHA-256 不一致", report["failures"][0]["reason"])
        self.assertIn("ExamplePlugin", health_check.build_markdown(report))


if __name__ == "__main__":
    unittest.main()
