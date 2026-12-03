"""Maven bağımlılık tarayıcısı.

Girdi:
  - pom.xml (doğrudan bağımlılıklar, parent, <properties> ile sürüm çözümleme, satır numaraları)
  - isteğe bağlı: `mvn dependency:tree -DoutputFile=...` çıktısı (geçişli bağımlılıklar ve çözümlenmiş sürümler)
Çıktı: kriptografi kataloğuyla eşleşen bağımlılıklar (LibraryFinding).

Kapsam kuralı: Maven kapsamı 'test' olan bağımlılıklar üretim envanterine girmez; 'excluded' listesine yazılır.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

import yaml

from ..model import LibraryFinding, ScanResult

NS = {"m": "http://maven.apache.org/POM/4.0.0"}
EXCLUDED_SCOPES = {"test"}


@dataclass
class CatalogEntry:
    id: str
    group: str
    artifact_re: re.Pattern
    role: str

    def matches(self, group: str, artifact: str) -> bool:
        return group == self.group and bool(self.artifact_re.fullmatch(artifact))


def load_catalog(path: Path | None = None) -> list[CatalogEntry]:
    if path is None:
        text = resources.files("pqplan.data").joinpath("crypto_libraries.yaml").read_text(encoding="utf-8")
    else:
        text = Path(path).read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    return [CatalogEntry(e["id"], e["group"], re.compile(e["artifact"]), e.get("role", ""))
            for e in data["libraries"]]


# ---------------------------------------------------------------- pom.xml

@dataclass
class PomDependency:
    group: str
    artifact: str
    version: str | None
    scope: str
    line: int | None


@dataclass
class Pom:
    group: str | None
    artifact: str | None
    version: str | None
    parent: PomDependency | None
    dependencies: list[PomDependency]


def _text(el, tag):
    child = el.find(f"m:{tag}", NS)
    return child.text.strip() if child is not None and child.text else None


def _resolve(value: str | None, props: dict[str, str]) -> str | None:
    if value is None:
        return None
    for _ in range(5):  # iç içe özellikler için birkaç tur
        new = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), value)
        if new == value:
            break
        value = new
    return value


def _artifact_lines(pom_text: str) -> dict[str, list[int]]:
    """artifactId -> pom.xml'de geçtiği satırlar (doğrudan bağımlılıkların konumu için)."""
    out: dict[str, list[int]] = {}
    for n, line in enumerate(pom_text.split("\n"), start=1):
        m = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", line)
        if m:
            out.setdefault(m.group(1), []).append(n)
    return out


def parse_pom(path: Path) -> Pom:
    text = path.read_text(encoding="utf-8")
    root = ET.fromstring(text)
    lines = _artifact_lines(text)

    parent_el = root.find("m:parent", NS)
    parent = None
    if parent_el is not None:
        pa = _text(parent_el, "artifactId")
        parent = PomDependency(_text(parent_el, "groupId"), pa, _text(parent_el, "version"), "parent",
                               (lines.get(pa) or [None])[0])

    props: dict[str, str] = {}
    props_el = root.find("m:properties", NS)
    if props_el is not None:
        for p in props_el:
            props[p.tag.split("}")[-1]] = (p.text or "").strip()
    version = _text(root, "version") or (parent.version if parent else None)
    props.update({"project.version": version or "", "version": version or ""})

    deps = []
    seen: dict[str, int] = {}
    deps_el = root.find("m:dependencies", NS)
    for d in (deps_el.findall("m:dependency", NS) if deps_el is not None else []):
        a = _text(d, "artifactId")
        idx = seen.get(a, 0)
        seen[a] = idx + 1
        candidates = [ln for ln in lines.get(a, []) if not parent or ln != parent.line]
        deps.append(PomDependency(
            _resolve(_text(d, "groupId"), props), _resolve(a, props),
            _resolve(_text(d, "version"), props), _text(d, "scope") or "compile",
            candidates[idx] if idx < len(candidates) else None))
    return Pom(_text(root, "groupId") or (parent.group if parent else None), _text(root, "artifactId"),
               version, parent, deps)


# ---------------------------------------------------------------- dependency:tree

@dataclass
class TreeNode:
    group: str
    artifact: str
    version: str
    scope: str
    depth: int
    path: list[str]


_TREE_LINE = re.compile(r"^(?P<prefix>[|+\\\- ]*)(?P<coords>[^\s:]+:[^\s:]+:[^\s]+)")


def parse_dependency_tree(path: Path) -> list[TreeNode]:
    """`mvn dependency:tree -DoutputFile=...` çıktısını ayrıştırır (ilk satır kök projedir)."""
    nodes: list[TreeNode] = []
    stack: list[str] = []
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = re.sub(r"^\[INFO\]\s?", "", raw.rstrip())
        m = _TREE_LINE.match(line)
        if not m:
            continue
        depth = len(m.group("prefix")) // 3
        parts = m.group("coords").split(":")
        if depth == 0:  # kök proje: group:artifact:packaging:version
            stack = [f"{parts[0]}:{parts[1]}"]
            continue
        if len(parts) == 5:
            g, a, _type, v, scope = parts
        elif len(parts) == 6:
            g, a, _type, _classifier, v, scope = parts
        else:
            continue
        scope = scope.split()[0]
        stack = stack[:depth]
        nodes.append(TreeNode(g, a, v, scope, depth, stack + [f"{g}:{a}"]))
        stack.append(f"{g}:{a}")
    return nodes


def run_maven_tree(project_dir: Path) -> Path | None:
    """mvn kuruluysa dependency:tree çalıştırır ve çıktı dosyasının yolunu döner."""
    mvn = shutil.which("mvn")
    if not mvn:
        return None
    out = Path(tempfile.mkdtemp(prefix="pqplan-")) / "dependency-tree.txt"
    subprocess.run([mvn, "-B", "-q", "dependency:tree", f"-DoutputFile={out}"], cwd=project_dir, check=True)
    return out


# ---------------------------------------------------------------- tarama

def scan(project_dir: Path, dep_tree: Path | None = None, catalog: list[CatalogEntry] | None = None) -> ScanResult:
    project_dir = Path(project_dir)
    catalog = catalog or load_catalog()
    pom_path = project_dir / "pom.xml"
    if not pom_path.is_file():
        raise FileNotFoundError(f"pom.xml bulunamadı: {pom_path}")
    pom = parse_pom(pom_path)
    result = ScanResult(project_name=pom.artifact or project_dir.name, project_version=pom.version)
    direct = {(d.group, d.artifact): d for d in pom.dependencies}

    def entry_for(g, a):
        return next((e for e in catalog if e.matches(g, a)), None)

    found: dict[tuple[str, str], LibraryFinding] = {}

    def add(f: LibraryFinding):
        key = (f.group, f.artifact)
        target = result.excluded if f.maven_scope in EXCLUDED_SCOPES else None
        if target is not None:
            if all((x.group, x.artifact) != key for x in target):
                target.append(f)
            return
        old = found.get(key)
        if old is None or (f.direct and not old.direct) or len(f.path) < len(old.path):
            found[key] = f

    if dep_tree:
        for n in parse_dependency_tree(dep_tree):
            e = entry_for(n.group, n.artifact)
            if not e:
                continue
            d = direct.get((n.group, n.artifact))
            add(LibraryFinding(e.id, n.group, n.artifact, n.version, n.scope, n.depth == 1, n.path, e.role,
                               "pom.xml" if d else None, d.line if d else None))
    else:
        result.notes.append("dependency:tree çıktısı verilmedi; yalnızca pom.xml'deki doğrudan bağımlılıklar tarandı "
                            "(geçişli bağımlılıklar görünmez).")
        for d in pom.dependencies:
            e = entry_for(d.group, d.artifact)
            if e:
                add(LibraryFinding(e.id, d.group, d.artifact, d.version, d.scope, True,
                                   [f"{d.group}:{d.artifact}"], e.role, "pom.xml", d.line))

    # Parent (ör. spring-boot-starter-parent) framework sürümünü belirler.
    if pom.parent and pom.parent.group == "org.springframework.boot":
        e = entry_for("org.springframework.boot", "spring-boot")
        if e and ("org.springframework.boot", "spring-boot") not in found:
            add(LibraryFinding(e.id, "org.springframework.boot", "spring-boot", pom.parent.version, "parent", True,
                               [f"{pom.parent.group}:{pom.parent.artifact}"], e.role, "pom.xml", pom.parent.line))

    result.libraries = sorted(found.values(), key=lambda f: (f.catalog_id, f.artifact))
    return result
