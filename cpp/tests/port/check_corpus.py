#!/usr/bin/env python3
"""Check the committed Rust-to-C++ inventory using only source files."""

import argparse
import ast
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


PORT = Path(__file__).resolve().parent
ROOT = PORT.parents[2]
CPP_SUFFIXES = {".cc", ".cpp", ".cxx", ".h", ".hpp", ".inc"}


def unique(items, label):
    result = set()
    for item in items:
        if item in result:
            raise ValueError(f"duplicate {label}: {item}")
        result.add(item)
    return result


def array(value, label):
    if not isinstance(value, list):
        raise ValueError(f"{label}: expected an array")
    return value


def read_map(path, key):
    def object_from_pairs(pairs):
        unique((name for name, _ in pairs), f"JSON key in {path.name}")
        return dict(pairs)

    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=object_from_pairs)
    return array(data[key], f"{path.name} {key}")


def compare(actual, mapped, label):
    missing = sorted(actual - mapped)
    extra = sorted(mapped - actual)
    if missing:
        raise ValueError(f"unmapped {label}: {', '.join(missing)}")
    if extra:
        raise ValueError(f"unknown {label}: {', '.join(extra)}")


def paths(directory, pattern):
    return sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / directory).rglob(pattern)
                  if p.is_file() or p.is_symlink())


def source_file(name):
    path = (ROOT / name).resolve()
    if not path.is_relative_to(ROOT) or path.relative_to(ROOT).as_posix() != name or not path.is_file():
        raise ValueError(f"invalid source path: {name}")
    return path


# Keep literals atomic so fixture contents and comments cannot declare a test.
QUOTED = r'"(?:\\.|[^"\\])*"' + "|" + r"'(?:\\.|[^'\\\n])'"
RUST_RAW = r'(?:br|cr|r)(?P<hashes>\#*)".*?"(?P=hashes)'
CPP_RAW = r'(?:u8|[uUL])?R"(?P<delim>[^\s\\()]{0,16})\((?P<body>.*?)\)(?P=delim)"'


def token_pattern(raw_string):
    return re.compile(r"//[^\n]*|/\*|" + raw_string + "|" + QUOTED + r"|::|\w+|\S",
                      re.DOTALL | re.VERBOSE)


RUST_TOKEN = token_pattern(RUST_RAW)
CPP_TOKEN = token_pattern(CPP_RAW)
COMMENT_EDGE = re.compile(r"/\*|\*/")


def tokens(path, pattern):
    source = source_file(path).read_text(encoding="utf-8")
    result = []
    pos = 0
    while match := pattern.search(source, pos):
        token = match[0]
        pos = match.end()
        if token == "/*":
            depth = 1
            for edge in COMMENT_EDGE.finditer(source, pos):
                if edge[0] == "*/":
                    depth -= 1
                elif pattern is RUST_TOKEN:  # Rust block comments nest.
                    depth += 1
                if depth == 0:
                    pos = edge.end()
                    break
            else:
                raise ValueError(f"{path}: unterminated block comment")
        elif not token.startswith("//"):
            result.append(token)
    return result


def after_group(words, start, closing):
    depth = 1
    for index in range(start + 1, len(words)):
        if words[index] == words[start]:
            depth += 1
        elif words[index] == closing:
            depth -= 1
            if depth == 0:
                return index + 1
    raise ValueError(f"missing {closing} after {words[start]}")


def arguments(words):
    """Split a Rust attribute's arguments at top-level commas."""
    start = depth = 0
    for i, word in enumerate(words):
        if word in {"(", "[", "{"}:
            depth += 1
        elif word in {")", "]", "}"}:
            depth -= 1
        elif word == "," and depth == 0:
            yield words[start:i]
            start = i + 1
    if start < len(words):
        yield words[start:]


def test_attribute(attr):
    if attr[:1] == ["::"]:
        attr = attr[1:]
    if attr[:2] == ["cfg_attr", "("]:
        return any(test_attribute(a) for a in list(arguments(attr[2:-1]))[1:])
    return attr == ["test"] or attr[:3] == ["tokio", "::", "test"]


def requires_test(condition):
    if condition[:2] == ["all", "("]:
        return any(requires_test(term) for term in arguments(condition[2:-1]))
    if condition[:2] == ["any", "("]:
        return all(requires_test(term) for term in arguments(condition[2:-1]))
    return condition == ["test"]


def rust_items(path):
    """Read test attributes and out-of-line mod declarations, including #[path]."""
    words = tokens(path, RUST_TOKEN)
    tests, modules, attrs = [], [], []
    i = 0
    while i < len(words):
        if words[i:i + 2] == ["#", "["]:
            end = after_group(words, i + 1, "]")
            attrs.append(words[i + 2:end - 1])
            i = end
            continue
        if words[i] == "pub" and words[i + 1:i + 2] == ["("]:
            i = after_group(words, i + 1, ")")
            continue
        if words[i] in {"pub", "async", "unsafe", "const"}:
            i += 1
            continue
        if any(test_attribute(attr) for attr in attrs):
            if words[i] != "fn":
                raise ValueError(f"{path}: test attribute without a function")
            name = i + 3 if words[i + 1:i + 3] == ["r", "#"] else i + 1
            tests.append(words[name])
        if words[i] == "mod" and words[i + 2:i + 3] == [";"]:
            override = next((json.loads(a[2]) for a in attrs if a[:2] == ["path", "="]), None)
            gated = any(requires_test(a[2:-1]) for a in attrs if a[:2] == ["cfg", "("])
            modules.append((words[i + 1], override, gated))
        attrs.clear()
        i += 1
    return tests, modules


def test_only_modules(sources):
    declarations = {path: rust_items(path)[1] for path in sources}

    def child(parent, name, override):
        path = Path(parent)
        if override:
            return (path.parent / override).as_posix()
        base = path.parent if path.name in {"lib.rs", "main.rs", "mod.rs"} else path.with_suffix("")
        flat = (base / f"{name}.rs").as_posix()
        return flat if flat in declarations else (base / name / "mod.rs").as_posix()

    direct = {child(parent, name, override) for parent, mods in declarations.items()
              for name, override, gated in mods if gated}
    pending = list(direct)
    inherited = set()
    while pending:
        parent = pending.pop()
        for name, override, _ in declarations[parent]:
            path = child(parent, name, override)
            if path not in direct and path not in inherited:
                inherited.add(path)
                pending.append(path)
    return direct, inherited


def check_modules(entries):
    sources = set(paths("native/src", "*.rs"))
    compare(sources, unique((row["rust"] for row in entries), "module mapping"), "Rust module")
    direct, inherited = test_only_modules(sources)
    kinds = Counter()
    for row in entries:
        path, kind = row["rust"], row["kind"]
        kinds[kind] += 1
        if kind not in {"production", "partial-cli", "crate-root", "test-only", "test-only-child"}:
            raise ValueError(f"{path}: unknown module kind {kind}")
        if kind == "partial-cli" and not row.get("note"):
            raise ValueError(f"{path}: expected a partial CLI note")
        targets = unique(array(row["cpp"], path), f"C++ target for {path}")
        if not targets:
            raise ValueError(f"{path}: missing C++ target")
        for target in targets:
            part = source_file(target)
            if kind == "crate-root" and target == "cpp/CMakeLists.txt":
                valid = True
            else:
                roots = ("cpp/tests/",) if kind in {"test-only", "test-only-child"} else (
                    "cpp/src/", "cpp/include/")
                valid = target.startswith(roots) and part.suffix in CPP_SUFFIXES
            if not valid:
                raise ValueError(f"{path}: invalid C++ target {target}")
    for kind, expected in (("test-only", direct), ("test-only-child", inherited),
                           ("crate-root", {"native/src/lib.rs"}),
                           ("partial-cli", {"native/src/bin/watchdog-native-ops.rs"})):
        compare(expected, {row["rust"] for row in entries if row["kind"] == kind}, kind)
    return kinds


def cpp_cases():
    """Index doctest's literal TEST_CASE names by translation unit, including decorators."""
    locations = defaultdict(set)
    for path in paths("cpp/tests", "*"):
        if Path(path).suffix not in CPP_SUFFIXES:
            continue
        words = tokens(path, CPP_TOKEN)
        for i, word in enumerate(words):
            if word != "TEST_CASE":
                continue
            j = i + 2
            pieces = []
            while j < len(words):
                if words[j].startswith('"'):
                    pieces.append(ast.literal_eval(words[j]))
                elif raw := re.fullmatch(CPP_RAW, words[j], re.DOTALL):
                    pieces.append(raw["body"])
                else:
                    break
                j += 1
            if not pieces or words[i + 1] != "(" or words[j] not in {")", "*"}:
                raise ValueError(f"{path}: expected a literal TEST_CASE name")
            name = "".join(pieces)
            if path in locations[name]:
                raise ValueError(f"duplicate TEST_CASE: {path}::{name}")
            locations[name].add(path)
    return locations


def adapter_assignment(entry, engine, variable):
    selector = f"{entry.args.args[0].arg} == {engine!r}"
    values = []
    for arm in ast.walk(entry):
        if not isinstance(arm, ast.If) or ast.unparse(arm.test) != selector:
            continue
        for stmt in arm.body:
            if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id == variable
                                                    for t in stmt.targets):
                values.append(stmt.value)
    if len(values) != 1:
        raise ValueError(f"{entry.name}: expected one {variable} assignment for {engine}")
    return values[0]


def check_oracle(case):
    # This pair runs under the standalone replay driver, outside doctest.
    cpp, cmake, runner = (source_file(case[k]) for k in ("cpp", "cmake", "runner"))
    if not all(p.is_relative_to(ROOT / "cpp/parity") for p in (cpp, cmake, runner)):
        raise ValueError("expected oracle paths under cpp/parity")
    target, rust = case["target"], case["rust"]
    declaration = (r"^\s*(?i:add_executable)\s*\(\s*" + re.escape(target) + r"\s+"
                   + re.escape(cpp.relative_to(cmake.parent).as_posix()) + r"(?=[\s)])")
    if not re.search(declaration, cmake.read_text(encoding="utf-8"), re.MULTILINE):
        raise ValueError(f"{cmake}: missing oracle target {target} for {cpp}")
    driver = ast.parse(runner.read_text(encoding="utf-8"))
    entries = [f for f in driver.body if isinstance(f, ast.FunctionDef) and f.name == case["entry"]]
    if len(entries) != 1:
        raise ValueError(f"{runner}: expected one oracle entry {case['entry']}")
    args = ast.literal_eval(adapter_assignment(entries[0], "rust", "args"))
    binary = adapter_assignment(entries[0], "cpp", "binary")
    has_binary = (isinstance(binary, ast.BinOp) and isinstance(binary.op, ast.Div)
                  and isinstance(binary.right, ast.Constant) and Path(binary.right.value).name == target)
    if not has_binary or ("--exact", rust) not in zip(args, args[1:]):
        raise ValueError(f"{runner}: missing oracle pairing for {rust} and {target}")


def rust_name(case):
    return case if isinstance(case, str) else case["rust"]


def behavioral_targets(case, defaults, locations, path):
    name = rust_name(case)
    exact = {(file, name) for file in locations.get(name, ())}
    if isinstance(case, str):
        if len(exact) != 1 or not locations[name] <= defaults:
            raise ValueError(f"{path}::{name}: expected one exact TEST_CASE in the listed files")
        return exact
    kind = case["kind"]
    targets = unique(((t["file"], t["name"]) for t in array(case["targets"], name)),
                     f"target for {name}")
    if kind == "exact":
        if not exact or targets != exact:
            raise ValueError(f"{path}::{name}: list every exact TEST_CASE")
    elif (kind == "split" and len(targets) >= 2) or (kind == "mapped" and len(targets) == 1):
        if exact:
            raise ValueError(f"{path}::{name}: an exact TEST_CASE exists")
    else:
        raise ValueError(f"{path}::{name}: invalid {kind} mapping with {len(targets)} targets")
    return targets


def check_tests(entries):
    sources = set(paths("native/tests", "*.rs"))
    compare(sources, unique((row["rust"] for row in entries), "test file mapping"), "Rust test file")
    locations = cpp_cases()
    counts = Counter()
    owners = defaultdict(list)
    for row in entries:
        path = row["rust"]
        cases = array(row["tests"], path)
        source_names = unique(rust_items(path)[0], f"Rust test in {path}")
        compare(source_names, unique(map(rust_name, cases), f"test mapping in {path}"),
                f"Rust test in {path}")
        defaults = unique(array(row.get("cpp", []), path), f"default C++ file for {path}")
        used = set()
        for case in cases:
            name = rust_name(case)
            kind = "exact" if isinstance(case, str) else case["kind"]
            counts[kind] += 1
            if isinstance(case, dict) and not case.get("note"):
                raise ValueError(f"{path}::{name}: explicit mappings need a note")
            if kind == "oracle":
                check_oracle(case)
                continue
            covered_by = None if isinstance(case, str) else case.get("covered_by")
            for file, target in behavioral_targets(case, defaults, locations, path):
                if file not in locations.get(target, ()):
                    raise ValueError(f"{path}::{name}: missing TEST_CASE {file}::{target}")
                if kind == "exact":
                    used.add(file)
                owners[file, target].append((path, name, covered_by))
        if defaults - used:
            raise ValueError(f"{path}: unused default C++ file {min(defaults - used)}")
    for target, references in owners.items():
        primary = [(p, n) for p, n, parent in references if parent is None]
        if len(primary) != 1 or any((p, parent) != primary[0] for p, _, parent in references
                                    if parent is not None):
            raise ValueError(f"duplicate or unowned TEST_CASE mapping: {target}")
    return counts


def check(test_map):
    modules = check_modules(read_map(PORT / "module-map.json", "modules"))
    files = read_map(test_map, "files")
    tests = check_tests(files)
    return modules, len(files), tests


def self_test(test_map):
    entries = read_map(test_map, "files")
    row = next(row for row in entries if row["tests"])
    removed = rust_name(row["tests"].pop(0))
    expected = f"corpus check failed: unmapped Rust test in {row['rust']}: {removed}"
    with tempfile.TemporaryDirectory() as directory:
        copy = Path(directory) / "test-map.json"
        copy.write_text(json.dumps({"files": entries}), encoding="utf-8")
        result = subprocess.run([sys.executable, "-B", __file__, "--test-map", str(copy)],
                                capture_output=True, text=True)
        if result.returncode != 1 or result.stderr.strip() != expected:
            raise ValueError(f"missing-mapping control: expected exit 1 and '{expected}', "
                             f"got exit {result.returncode} and '{result.stderr.strip()}'")
    print(f"Self-test passed: rejected missing mapping for {row['rust']}::{removed}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="also remove a mapping from a temporary copy")
    parser.add_argument("--test-map", type=Path, default=PORT / "test-map.json",
                        help="check this test map against the same source tree")
    args = parser.parse_args()
    modules, files, tests = check(args.test_map)
    total = sum(modules.values())
    print(f"Rust modules: {total}/{total} ({modules['production']} production, "
          f"{modules['test-only']} test-only, {modules['test-only-child']} test-only children, "
          f"{modules['crate-root']} crate root, {modules['partial-cli']} partial CLI)")
    print(f"Rust integration files: {files}/{files}")
    mapped = tests["mapped"] + tests["split"]
    behavior = tests["exact"] + mapped
    print(f"Rust test functions: {sum(tests.values())} ({behavior} behavioral = {tests['exact']} exact"
          f" + {mapped} mapped, {tests['oracle']} oracle)")
    if args.self_test:
        self_test(args.test_map)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, TypeError, IndexError, SyntaxError) as error:
        sys.exit(f"corpus check failed: {error}")
