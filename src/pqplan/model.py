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
class Occurrence:
    location: str  # proje köküne göre göreli yol
    line: int | None = None


@dataclass
class CryptoFinding:
    """Bir kriptografi kullanımı (konfigürasyon, kütüphane kullanımı vb.).

    usage_type karar tablosunun S1 sorusudur: KE (anahtar değişimi/taşıma, gizlilik), SIG (imza),
    SYM (simetrik/özet/MAC/parola özeti), PQC (zaten kuantum sonrası).
    """

    name: str
    asset_type: str  # protocol | algorithm | related-crypto-material
    usage_type: str  # KE | SIG | SYM | PQC
    source: str  # config | library-usage | ...
    definition: str  # config | code
    component: str  # ilgili bileşen (bilgi tabanı anahtarı), ör. spring-boot, kafka-clients
    occurrences: list[Occurrence] = field(default_factory=list)
    algorithms: list[str] = field(default_factory=list)
    attributes: dict[str, str] = field(default_factory=dict)
    implicit: bool = False  # algoritma yazılmamış, varsayılandan geliyor


@dataclass
class ScanResult:
    project_name: str
    project_version: str | None
    libraries: list[LibraryFinding] = field(default_factory=list)
    excluded: list[LibraryFinding] = field(default_factory=list)  # ör. yalnızca test kapsamında
    findings: list[CryptoFinding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
