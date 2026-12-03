"""Komut satırı arayüzü.

    pqplan scan <proje-dizini> --out <çıktı-dizini> [--dep-tree <dosya> | --run-maven]

Sürüm 0.2: Maven bağımlılık tarayıcısı + Spring/Kafka konfigürasyon tarayıcısı. Sonraki sürümler:
Semgrep kuralları, CBOMkit CBOM'u ile birleştirme (--cbomkit), önceliklendirme ve öneri.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .cbom import write_cbom
from .scanners import maven, spring_config


def _summary(result) -> str:
    lines = [f"pqplan {__version__} — {result.project_name} {result.project_version or ''}".rstrip(), ""]
    lines.append(f"Kriptografi açısından ilgili bağımlılıklar: {len(result.libraries)}")
    for lib in result.libraries:
        kind = "doğrudan" if lib.direct else "geçişli: " + " > ".join(lib.path[:-1])
        lines.append(f"  - {lib.group}:{lib.artifact}:{lib.version} [{lib.maven_scope}] ({lib.catalog_id}; {kind})")
    lines.append(f"Konfigürasyondan kriptografi kullanımları: {sum(1 for f in result.findings if f.source == 'config')}")
    for f in result.findings:
        locs = ", ".join(f"{o.location}:{o.line}" for o in f.occurrences[:3])
        algs = f" [{', '.join(f.algorithms)}]" if f.algorithms else ""
        imp = " (örtük)" if f.implicit else ""
        lines.append(f"  - {f.name}{algs}{imp} — {f.usage_type}, profil: {f.attributes.get('profile', '-')} — {locs}")
    if result.excluded:
        lines.append(f"Kapsam dışı (yalnızca test): {len(result.excluded)}")
        for lib in result.excluded:
            lines.append(f"  - {lib.group}:{lib.artifact}:{lib.version}")
    for n in result.notes:
        lines.append(f"Not: {n}")
    return "\n".join(lines)


def cmd_scan(args) -> int:
    project = Path(args.project).resolve()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    tree = Path(args.dep_tree) if args.dep_tree else None
    if args.run_maven and tree is None:
        tree = maven.run_maven_tree(project)
        if tree is None:
            print("Uyarı: mvn bulunamadı; yalnızca pom.xml taranacak.", file=sys.stderr)
    result = maven.scan(project, dep_tree=tree)
    findings, notes = spring_config.scan(project)
    result.findings.extend(findings)
    result.notes.extend(notes)
    write_cbom(result, out / "cbom.json")
    summary = _summary(result)
    (out / "summary.txt").write_text(summary + "\n", encoding="utf-8")
    print(summary)
    print(f"\nCBOM yazıldı: {out / 'cbom.json'}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="pqplan", description="Spring Boot uygulamaları için PQC geçiş planlayıcısı")
    p.add_argument("--version", action="version", version=f"pqplan {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="bir Spring Boot projesini tara ve CBOM üret")
    s.add_argument("project", help="proje dizini (pom.xml içeren)")
    s.add_argument("--out", required=True, help="çıktı dizini")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--dep-tree", help="`mvn dependency:tree -DoutputFile=...` çıktısı")
    g.add_argument("--run-maven", action="store_true", help="mvn dependency:tree komutunu kendisi çalıştır")
    s.set_defaults(func=cmd_scan)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
