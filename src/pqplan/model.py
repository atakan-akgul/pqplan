"""Tarayıcıların ortak bulgu modeli."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class LibraryFinding:
    """Kriptografi açısından ilgili bir bağımlılık (CBOM'da 'library' bileşeni olur)."""

    catalog_id: str
    group: str
    artifact: str
    version: str | None
    maven_scope: str
    direct: bool
    path: list[str] = field(default_factory=list)  # kökten bu bağımlılığa giden zincir (group:artifact)
    role: str = ""
    declared_in: str | None = None  # doğrudan bağımlılıklar için pom.xml yolu
    line: int | None = None  # pom.xml'deki <artifactId> satırı

    @property
    def purl(self) -> str:
        v = f"@{self.version}" if self.version else ""
        return f"pkg:maven/{self.group}/{self.artifact}{v}"


@dataclass
class ScanResult:
    project_name: str
    project_version: str | None
    libraries: list[LibraryFinding] = field(default_factory=list)
    excluded: list[LibraryFinding] = field(default_factory=list)  # ör. yalnızca test kapsamında
    notes: list[str] = field(default_factory=list)
