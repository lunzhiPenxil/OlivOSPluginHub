"""OPK 安全扫描与元数据提取（市场 CI 与客户端 opkAPI 同标准）。

该模块在仓库内实现与 OlivOS `core/opkAPI.py` 同等意图的校验规则：
- ZIP 炸弹 / 压缩比 / 成员数量 / 解压总大小上限
- 符号链接、路径穿越、绝对路径、反斜杠、大小写冲突
- 套娃目录 / 内嵌 OPK(ZIP) 拦截（市场准入要求标准平铺 OPK）
- `app.json` UTF-8 无 BOM、严格 JSON、必填字段与 `namespace` 合法性
- `main.py` 入口检查
- 二进制 / 脚本文件告警清单
- Python 源码 `ast` 导入分析（顶层必选 vs try 保护的导入）
- 确定性安全线索（敏感路径、危险调用、混淆特征、外联域名）
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
import keyword
import math
import re
import stat
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from schema_validation import loads_strict

MAX_OPK_BYTES = 100 * 1024 * 1024  # 与 StageStore 单文件上限一致（100 MiB）
MAX_MEMBERS = 5000
MAX_TOTAL_UNCOMPRESSED = 256 * 1024 * 1024
MAX_MEMBER_UNCOMPRESSED = 64 * 1024 * 1024
MAX_COMPRESSION_RATIO = 100
MAX_APP_JSON_BYTES = 1024 * 1024
MAX_SANE_PY_FILE_REPORT = 2000

# 严格模式保留原始必填字段；兼容模式（compat_mode=True）按 OlivOS 运行时默认值处理缺失字段
APP_REQUIRED_FIELDS = ("namespace", "name", "author", "version", "svn", "compatible_svn")
APP_REQUIRED_FIELDS_COMPAT = ("namespace", "name")
APP_DEFAULT_VERSION = "0"
APP_DEFAULT_SVN = 0
APP_DEFAULT_COMPATIBLE_SVN = 0
APP_DEFAULT_AUTHOR = "N/A"

BINARY_SUFFIXES = {
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".pyd",
    ".bat",
    ".cmd",
    ".ps1",
    ".sh",
    ".com",
    ".msi",
    ".scr",
    ".jar",
}

WIN_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

SENSITIVE_PATH_TOKENS = (
    "webui_auth.json",
    "account.json",
    "webui_token.txt",
)

DANGEROUS_NAME_CALLS = {"eval", "exec", "compile", "__import__"}

DANGEROUS_DOTTED_USES = {
    "os.system",
    "os.popen",
    "os.fork",
}
DANGEROUS_DOTTED_PREFIXES = ("os.exec", "os.spawn", "subprocess.", "ctypes.")

EXTERNAL_URL_RE = re.compile(r"https?://([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)")
OBFUSCATION_LONG_LINE = 500

# Python 2 兼容分支中的标准库模块名；Python 3 运行时不会执行这些导入，避免 vendored 代码误报
LEGACY_PY2_STDLIB_MODULES = frozenset(
    {
        "BaseHTTPServer",
        "ConfigParser",
        "Cookie",
        "HTMLParser",
        "Queue",
        "SimpleHTTPServer",
        "SocketServer",
        "StringIO",
        "Tkinter",
        "cStringIO",
        "cookielib",
        "exceptions",
        "htmlentitydefs",
        "httplib",
        "thread",
        "urllib2",
        "urlparse",
    }
)

# 解释器内置模块（PyPy 等特定实现的运行时模块，不属于第三方依赖）
INTERPRETER_BUILTIN_MODULES = frozenset({"__pypy__"})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_namespace(namespace: Any, *, compat_mode: bool = False) -> list[str]:
    errors: list[str] = []
    if not isinstance(namespace, str) or not namespace:
        return ["namespace 必须是非空字符串"]
    if len(namespace) > 128:
        errors.append("namespace 长度不能超过 128")
    if not namespace.isidentifier():
        errors.append(f"namespace {namespace!r} 不是合法 Python 标识符")
    if keyword.iskeyword(namespace):
        errors.append(f"namespace {namespace!r} 是 Python 关键字")
    if namespace.upper() in WIN_RESERVED_NAMES:
        errors.append(f"namespace {namespace!r} 是 Windows 保留设备名")
    if not compat_mode and not namespace.isascii():
        errors.append(f"namespace {namespace!r} 含非 ASCII 字符（仅兼容模式允许）")
    return errors


def _normalize_zip_member_name(name: str, compat_mode: bool) -> tuple[str, bool]:
    """兼容模式下将 ZIP 成员名中的反斜杠视为路径分隔符。"""
    if compat_mode and "\\" in name:
        return name.replace("\\", "/"), True
    return name, False


def _parse_zip_member_name(name: str, errors: list[str], warnings: list[str]) -> tuple[bool, bool]:
    """校验成员路径是否安全。返回 (是否合法, 是否目录)。"""
    if "\x00" in name:
        errors.append(f"ZIP 成员名包含 NUL 字符: {name!r}")
        return False, False
    if "\\" in name:
        errors.append(f"ZIP 成员名包含反斜杠（路径穿越风险）: {name!r}")
        return False, name.endswith("\\")
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        errors.append(f"ZIP 成员使用绝对路径: {name!r}")
        return False, False
    is_dir = name.endswith("/")
    raw_parts = name.rstrip("/").split("/")
    if any(part in ("", ".", "..") for part in raw_parts):
        errors.append(f"ZIP 成员名包含非法路径片段: {name!r}")
        return False, is_dir
    for part in raw_parts:
        stem = part.split(".")[0].upper()
        if stem in WIN_RESERVED_NAMES:
            warnings.append(f"ZIP 成员名使用 Windows 保留设备名: {name!r}")
    return True, is_dir


def _handler_catches_import_error(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    exceptions = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    for exc in exceptions:
        if isinstance(exc, ast.Name) and exc.id in (
            "ImportError",
            "ModuleNotFoundError",
            "Exception",
            "BaseException",
        ):
            return True
    return False


def _dotted_name(node: ast.AST) -> str | None:
    parts: list[str] = []
    cur: Any = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


def _is_test_source_path(rel_path: str) -> bool:
    parts = PurePosixPath(rel_path).parts
    if not parts:
        return False
    filename = parts[-1].lower()
    if filename.startswith("test_") or filename.endswith("_test.py"):
        return True
    return any(part.lower() in {"test", "tests"} for part in parts[:-1])


def _analyze_python_source(
    rel_path: str,
    source: str,
    *,
    local_modules: set[str],
    dependency_namespaces: set[str],
    collect_imports: bool = True,
) -> dict[str, Any]:
    """分析单个 .py 文件：导入（含可选保护）、危险调用、敏感路径、混淆、外联域名。"""
    result: dict[str, Any] = {
        "required_imports": {},
        "optional_imports": {},
        "errors": [],
        "warnings": [],
        "clues": {
            "dangerous_calls": [],
            "sensitive_paths": [],
            "obfuscation": [],
            "external_domains": [],
        },
    }
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        result["errors"].append(f"{rel_path}: Python 语法错误: {exc.msg} (line {exc.lineno})")
        return result

    dep_lower = {ns.lower() for ns in dependency_namespaces}

    def record_import(module: str, optional: bool, lineno: int) -> None:
        if not collect_imports:
            return
        root = module.split(".")[0]
        if not root:
            return
        if root in local_modules or root.lower() == "olivos" or root == "plugin":
            return
        if root in sys.stdlib_module_names or root in sys.builtin_module_names:
            return
        if root in LEGACY_PY2_STDLIB_MODULES:
            return
        if root in INTERPRETER_BUILTIN_MODULES:
            return
        if root in dependency_namespaces or root.lower() in dep_lower:
            return
        bucket = result["optional_imports"] if optional else result["required_imports"]
        bucket.setdefault(module, []).append(f"{rel_path}:{lineno}")

    try_nodes = tuple(
        t for t in (getattr(ast, "Try", None), getattr(ast, "TryStar", None)) if t is not None
    )

    def walk(node: ast.AST, optional: bool) -> None:
        if isinstance(node, try_nodes):
            catches = any(_handler_catches_import_error(h) for h in node.handlers)
            for child in node.body:
                walk(child, optional or catches)
            for handler in node.handlers:
                walk(handler, optional)
            for child in node.orelse:
                walk(child, optional)
            for child in node.finalbody:
                walk(child, optional)
            return
        if isinstance(node, ast.Import):
            for alias in node.names:
                record_import(alias.name, optional, node.lineno)
            return
        if isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                record_import(node.module, optional, node.lineno)
            return
        if isinstance(node, ast.Call):
            dotted = _dotted_name(node.func)
            if dotted:
                root, _, _ = dotted.partition(".")
                if (
                    dotted in DANGEROUS_NAME_CALLS
                    or dotted in DANGEROUS_DOTTED_USES
                    or dotted.startswith(DANGEROUS_DOTTED_PREFIXES)
                ):
                    result["clues"]["dangerous_calls"].append(f"{rel_path}:{node.lineno}: {dotted}()")
        for child in ast.iter_child_nodes(node):
            walk(child, optional)

    walk(tree, False)

    # 字符串常量线索：敏感路径 + 外联域名
    for lineno, line in enumerate(source.splitlines(), start=1):
        for token in SENSITIVE_PATH_TOKENS:
            if token in line:
                result["clues"]["sensitive_paths"].append(f"{rel_path}:{lineno}: {token}")
        if len(line) > OBFUSCATION_LONG_LINE and any(
            marker in line for marker in ("base64", "b64decode", "zlib", "marshal", "codecs.decode")
        ):
            result["clues"]["obfuscation"].append(
                f"{rel_path}:{lineno}: 超长编码行（{len(line)} 字符）"
            )
        for match in EXTERNAL_URL_RE.finditer(line):
            domain = match.group(1).lower()
            result["clues"]["external_domains"].append(domain)

    lowered = source.lower()
    if ("b64decode" in lowered or "zlib.decompress" in lowered) and any(
        call in lowered for call in ("exec(", "eval(", "marshal.loads", "compile(")
    ):
        result["clues"]["obfuscation"].append(f"{rel_path}: 疑似编码/压缩后动态执行")

    result["clues"]["external_domains"] = sorted(set(result["clues"]["external_domains"]))
    return result


def _merge_clues(target: dict[str, Any], clues: dict[str, Any]) -> None:
    for key in ("dangerous_calls", "sensitive_paths", "obfuscation"):
        target[key].extend(clues[key])
    target["external_domains"].extend(clues["external_domains"])


def inspect_opk(
    path_or_bytes: str | Path | bytes,
    *,
    filename: str | None = None,
    expected_namespace: str | None = None,
    require_exact_filename: bool = False,
    dependency_namespaces: set[str] | None = None,
    compat_mode: bool = False,
) -> dict[str, Any]:
    """扫描一个 OPK 文件并返回结构化检查结果。"""
    errors: list[str] = []
    warnings: list[str] = []
    dependency_namespaces = set(dependency_namespaces or ())

    if isinstance(path_or_bytes, (str, Path)):
        p = Path(path_or_bytes)
        if filename is None:
            filename = p.name
        try:
            data = p.read_bytes()
        except OSError as exc:
            return _failure(filename or str(path_or_bytes), f"无法读取 OPK 文件: {exc}")
    else:
        data = bytes(path_or_bytes)
        if filename is None:
            errors.append("缺少 filename 参数")

    size = len(data)
    sha256 = hashlib.sha256(data).hexdigest()
    report: dict[str, Any] = {
        "ok": False,
        "filename": filename or "",
        "size": size,
        "sha256": sha256,
        "namespace": None,
        "app": None,
        "nested": False,
        "binary_files": [],
        "files": [],
        "imports": {"required": {}, "optional": {}},
        "clues": {
            "dangerous_calls": [],
            "sensitive_paths": [],
            "obfuscation": [],
            "external_domains": [],
        },
        "errors": errors,
        "warnings": warnings,
        "audit": {
            "has_binaries": False,
            "binary_files": [],
            "checked_at": _utc_now_iso(),
            "ci_passed": False,
        },
    }

    def finalize() -> dict[str, Any]:
        report["ok"] = len(errors) == 0
        report["audit"]["ci_passed"] = report["ok"]
        report["audit"]["binary_files"] = sorted(report["binary_files"])
        report["audit"]["has_binaries"] = bool(report["binary_files"])
        report["clues"]["dangerous_calls"] = sorted(set(report["clues"]["dangerous_calls"]))
        report["clues"]["sensitive_paths"] = sorted(set(report["clues"]["sensitive_paths"]))
        report["clues"]["obfuscation"] = sorted(set(report["clues"]["obfuscation"]))
        report["clues"]["external_domains"] = sorted(set(report["clues"]["external_domains"]))
        return report

    if filename:
        if "/" in filename or "\\" in filename:
            errors.append(f"OPK 文件名不能包含路径分隔符: {filename!r}")
        if not filename.lower().endswith(".opk"):
            errors.append(f"OPK 文件名必须以 .opk 结尾: {filename!r}")
    if size == 0:
        errors.append("OPK 文件为空")
        return finalize()
    if size > MAX_OPK_BYTES:
        errors.append(f"OPK 文件超过大小上限 {MAX_OPK_BYTES} 字节")
        return finalize()

    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        errors.append(f"不是合法的 ZIP/OPK 文件: {exc}")
        return finalize()

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_MEMBERS:
            errors.append(f"ZIP 成员数量超过上限 {MAX_MEMBERS}（实际 {len(infos)}）")
            return finalize()

        seen_lower: dict[str, str] = {}
        total_uncompressed = 0
        file_infos: dict[str, zipfile.ZipInfo] = {}
        all_names: list[str] = []
        ignored_macos = 0
        normalized_backslashes = 0

        for info in infos:
            name, backslash_normalized = _normalize_zip_member_name(info.filename, compat_mode)
            if backslash_normalized:
                normalized_backslashes += 1
            if compat_mode and "__MACOSX" in re.split(r"[\\/]", name):
                ignored_macos += 1
                continue
            all_names.append(name)
            valid, is_dir = _parse_zip_member_name(name, errors, warnings)
            if not valid:
                continue
            # 大小写冲突（Windows / macOS 文件系统会互相覆盖）
            lowered = name.rstrip("/").lower()
            if lowered in seen_lower and seen_lower[lowered] != name:
                errors.append(f"ZIP 成员大小写冲突: {seen_lower[lowered]!r} vs {name!r}")
            else:
                seen_lower[lowered] = name

            if info.flag_bits & 0x1:
                errors.append(f"不允许加密的 ZIP 成员: {name}")
                continue

            mode = (info.external_attr >> 16) & 0xFFFF
            if mode and stat.S_ISLNK(mode):
                errors.append(f"不允许符号链接成员: {name}")
                continue
            if mode and stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR):
                warnings.append(f"非常规文件类型成员: {name}")

            if is_dir:
                continue

            if info.file_size > MAX_MEMBER_UNCOMPRESSED:
                errors.append(f"成员解压体积超过上限: {name} ({info.file_size} 字节)")
                continue
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_TOTAL_UNCOMPRESSED:
                errors.append(f"ZIP 解压总大小超过上限 {MAX_TOTAL_UNCOMPRESSED} 字节")
                return finalize()

            if info.file_size >= 64 * 1024:
                ratio = info.file_size / max(info.compress_size, 1)
                if info.compress_size == 0 or ratio > MAX_COMPRESSION_RATIO:
                    errors.append(
                        f"ZIP 压缩比异常（疑似 ZIP 炸弹）: {name} "
                        f"压缩后 {info.compress_size} / 解压后 {info.file_size}"
                    )
                    continue

            if name.lower().endswith((".opk", ".zip")):
                report["nested"] = True
                errors.append(f"不允许内嵌 OPK/ZIP（套娃包）: {name}")
                continue
            file_infos[name] = info

        if ignored_macos:
            warnings.append(f"已忽略 macOS 元数据目录 __MACOSX/（{ignored_macos} 个成员）")
        if normalized_backslashes:
            warnings.append(
                f"兼容模式：已将 {normalized_backslashes} 个 ZIP 成员名的反斜杠视为路径分隔符"
            )
        report["files"] = sorted(file_infos.keys())

        if "app.json" not in file_infos:
            nested_candidates = [n for n in file_infos if n.lower().endswith("/app.json")]
            if nested_candidates:
                report["nested"] = True
                errors.append(
                    "app.json 不在 OPK 根目录（疑似套娃目录，市场准入要求平铺 OPK）: "
                    + nested_candidates[0]
                )
            else:
                errors.append("OPK 根目录缺少 app.json")
            return finalize()

        app_info = file_infos["app.json"]
        if app_info.file_size > MAX_APP_JSON_BYTES:
            errors.append("app.json 体积过大")
            return finalize()
        try:
            app_raw = zf.read(app_info)
        except (RuntimeError, zipfile.BadZipFile) as exc:
            errors.append(f"无法读取 app.json: {exc}")
            return finalize()
        if app_raw.startswith(b"\xef\xbb\xbf"):
            errors.append("app.json 不允许包含 UTF-8 BOM")
            app_raw = app_raw[3:]
        try:
            app_text = app_raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"app.json 不是合法 UTF-8 编码: {exc}")
            return finalize()
        try:
            app = loads_strict(app_text)
        except ValueError as exc:
            errors.append(f"app.json 不是合法严格 JSON: {exc}")
            return finalize()
        if not isinstance(app, dict):
            errors.append("app.json 顶层必须是 JSON 对象")
            return finalize()

        app_required = APP_REQUIRED_FIELDS if not compat_mode else APP_REQUIRED_FIELDS_COMPAT
        for field in app_required:
            if field not in app:
                errors.append(f"app.json 缺少必填字段 '{field}'")
        namespace = app.get("namespace")
        errors.extend(validate_namespace(namespace, compat_mode=compat_mode))
        name_value = app.get("name")
        if not isinstance(name_value, str) or not name_value.strip():
            errors.append("app.json 字段 'name' 必须是非空字符串")
        author_value = app.get("author", APP_DEFAULT_AUTHOR) if compat_mode else app.get("author")
        if (not compat_mode or "author" in app) and (
            not isinstance(author_value, str) or not author_value.strip()
        ):
            errors.append("app.json 字段 'author' 必须是非空字符串")
        version_value = app.get("version", APP_DEFAULT_VERSION) if compat_mode else app.get("version")
        if (not compat_mode or "version" in app) and (
            not isinstance(version_value, str) or not version_value.strip()
        ):
            errors.append("app.json 字段 'version' 必须是非空字符串")
        svn_raw = app.get("svn", APP_DEFAULT_SVN) if compat_mode else app.get("svn")
        if not compat_mode:
            if isinstance(svn_raw, int) and not isinstance(svn_raw, bool) and svn_raw >= 0:
                svn_value = svn_raw
            else:
                errors.append("app.json 字段 'svn' 必须是非负整数")
                svn_value = APP_DEFAULT_SVN
        elif "svn" not in app:
            svn_value = APP_DEFAULT_SVN
        elif isinstance(svn_raw, bool):
            errors.append("app.json 字段 'svn' 必须是非负整数或数字")
            svn_value = APP_DEFAULT_SVN
        elif isinstance(svn_raw, (int, float)):
            if not math.isfinite(float(svn_raw)) or svn_raw < 0:
                errors.append("app.json 字段 'svn' 必须是非负整数或数字")
                svn_value = APP_DEFAULT_SVN
            else:
                svn_value = int(svn_raw)
                if isinstance(svn_raw, float) and svn_raw != svn_value:
                    warnings.append(
                        f"app.json svn ({svn_raw}) 不是整数，已按整数部分 {svn_value} 处理"
                    )
        elif isinstance(svn_raw, str):
            match = re.match(r"^\s*(\d+)(?:\.\d+)*\s*$", svn_raw)
            if match:
                svn_value = int(match.group(1))
                warnings.append(
                    f"app.json svn ({svn_raw!r}) 不是整数，已按整数部分 {svn_value} 处理"
                )
            else:
                errors.append("app.json 字段 'svn' 必须是非负整数、数字或数字字符串")
                svn_value = APP_DEFAULT_SVN
        else:
            errors.append("app.json 字段 'svn' 必须是非负整数、数字或数字字符串")
            svn_value = APP_DEFAULT_SVN
        compatible_raw = (
            app.get("compatible_svn", APP_DEFAULT_COMPATIBLE_SVN)
            if compat_mode
            else app.get("compatible_svn")
        )
        if isinstance(compatible_raw, int) and not isinstance(compatible_raw, bool) and compatible_raw >= 0:
            compatible_value = compatible_raw
        else:
            errors.append("app.json 字段 'compatible_svn' 必须是非负整数")
            compatible_value = APP_DEFAULT_COMPATIBLE_SVN
        if isinstance(namespace, str):
            report["namespace"] = namespace
            if expected_namespace and namespace != expected_namespace:
                errors.append(
                    f"app.json 的 namespace ({namespace}) 与市场登记不一致 ({expected_namespace})"
                )
            if require_exact_filename and filename and filename != f"{namespace}.opk":
                errors.append(
                    f"OPK 文件名必须严格等于 <namespace>.opk（期望 {namespace}.opk，实际 {filename}）"
                )
        elif require_exact_filename and filename:
            errors.append("无法校验 OPK 文件名：app.json 缺少合法 namespace")

        support: list[dict[str, str]] = []
        raw_support = app.get("support")
        if isinstance(raw_support, list):
            for item in raw_support:
                if isinstance(item, dict):
                    support.append(
                        {
                            "sdk": str(item.get("sdk", "all")),
                            "platform": str(item.get("platform", "all")),
                            "model": str(item.get("model", "all")),
                        }
                    )

        priority_raw = app.get("priority")
        priority = priority_raw if isinstance(priority_raw, int) and not isinstance(priority_raw, bool) else 0
        message_mode = app.get("message_mode") if isinstance(app.get("message_mode"), str) else ""

        py_files = sorted(n for n in file_infos if n.lower().endswith(".py"))
        has_webui = bool(app.get("webui_config")) or any(
            n.startswith("webui/") for n in file_infos
        )
        has_menu = bool(app.get("menu_config"))
        has_schedule = bool(app.get("schedule_config")) or any(
            n.startswith("schedule/") for n in file_infos
        )

        report["app"] = {
            "namespace": namespace,
            "name": app.get("name"),
            "author": author_value,
            "version": version_value,
            "svn": svn_value,
            "compatible_svn": compatible_value,
            "info": app.get("info") if isinstance(app.get("info"), str) else "",
            "priority": priority,
            "message_mode": message_mode,
            "support": support,
            "features": {
                "has_webui": bool(has_webui),
                "has_menu": bool(has_menu),
                "has_schedule": bool(has_schedule),
            },
        }

        if "main.py" not in file_infos:
            errors.append("OPK 根目录缺少 main.py 入口文件")
        elif file_infos["main.py"].file_size == 0:
            warnings.append("main.py 为空文件")

        report["binary_files"] = sorted(
            n for n in file_infos if PurePosixPath(n).suffix.lower() in BINARY_SUFFIXES
        )

        # .pyc 无对应 .py 源码
        for name in file_infos:
            if name.lower().endswith(".pyc"):
                source_candidate = name[:-4] + ".py"
                if source_candidate not in file_infos:
                    report["clues"]["obfuscation"].append(f"无源码分发的字节码: {name}")

        # 本地模块名集合（顶层 .py 文件名 + 顶层包目录名）
        local_modules: set[str] = set()
        for name in py_files:
            parts = name.split("/")
            if len(parts) == 1:
                local_modules.add(PurePosixPath(parts[0]).stem)
            else:
                local_modules.add(parts[0])
        if isinstance(namespace, str) and namespace:
            local_modules.add(namespace)

        if len(py_files) > MAX_SANE_PY_FILE_REPORT:
            warnings.append(f".py 文件数量较多（{len(py_files)}），导入分析仅记录前 {MAX_SANE_PY_FILE_REPORT} 个")
            py_files = py_files[:MAX_SANE_PY_FILE_REPORT]

        for name in py_files:
            try:
                raw = zf.read(file_infos[name])
            except (RuntimeError, zipfile.BadZipFile) as exc:
                errors.append(f"无法读取源码文件 {name}: {exc}")
                continue
            try:
                source = raw.decode("utf-8-sig")
            except UnicodeDecodeError:
                errors.append(f"源码文件不是合法 UTF-8: {name}")
                continue
            analysis = _analyze_python_source(
                name,
                source,
                local_modules=local_modules,
                dependency_namespaces=dependency_namespaces,
                collect_imports=not _is_test_source_path(name),
            )
            errors.extend(analysis["errors"])
            warnings.extend(analysis["warnings"])
            for mod, locations in analysis["required_imports"].items():
                report["imports"]["required"].setdefault(mod, []).extend(locations)
            for mod, locations in analysis["optional_imports"].items():
                report["imports"]["optional"].setdefault(mod, []).extend(locations)
            _merge_clues(report["clues"], analysis["clues"])

    return finalize()


def _failure(filename: str, message: str) -> dict[str, Any]:
    return {
        "ok": False,
        "filename": filename,
        "size": 0,
        "sha256": "",
        "namespace": None,
        "app": None,
        "nested": False,
        "binary_files": [],
        "files": [],
        "imports": {"required": {}, "optional": {}},
        "clues": {
            "dangerous_calls": [],
            "sensitive_paths": [],
            "obfuscation": [],
            "external_domains": [],
        },
        "errors": [message],
        "warnings": [],
        "audit": {
            "has_binaries": False,
            "binary_files": [],
            "checked_at": _utc_now_iso(),
            "ci_passed": False,
        },
    }
