"""Spring Boot / Kafka konfigürasyon tarayıcısı.

`src/main/resources` altındaki `application*.yml|yaml|properties` dosyalarını okur ve kriptografi
belirleyen ayarlardan bulgu üretir. Kapsanan ayar aileleri (Spring Boot 3.x/4.x referans dokümantasyonu):

  1. Gömülü sunucu TLS'i:        server.ssl.*  (server.ssl.enabled=false ise bulgu yok)
  2. SSL bundle'ları:            spring.ssl.bundle.{jks,pem}.<ad>.*  ve kullanıldıkları yer (server.ssl.bundle,
                                 spring.kafka.ssl.bundle)
  3. OAuth2 Resource Server JWT: spring.security.oauth2.resourceserver.jwt.*
                                 jws-algorithms yoksa Spring Security'nin varsayılanı RS256 (örtük kriptografi)
  4. Kafka istemcisi:            spring.kafka[.producer|.consumer|.admin|.streams].security.protocol, .ssl.*,
                                 spring.kafka.properties.{ssl.*, sasl.mechanism}

Yorum satırları YAML/properties ayrıştırıcısı tarafından atlanır. Spring'in gevşek bağlama (relaxed binding)
kuralına uygun olarak anahtarlar karşılaştırılırken küçük harfe çevrilir ve '-' / '_' yok sayılır.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from ..model import CryptoFinding, Occurrence

CONFIG_GLOBS = ["application*.yml", "application*.yaml", "application*.properties",
                "bootstrap*.yml", "bootstrap*.yaml", "bootstrap*.properties"]
JWT_DEFAULT_ALG = "RS256"  # Spring Security 7.2: NimbusJwtDecoder varsayılan olarak yalnızca RS256'ya güvenir
KAFKA_CLIENT_PREFIXES = ["spring.kafka", "spring.kafka.producer", "spring.kafka.consumer",
                         "spring.kafka.admin", "spring.kafka.streams"]


@dataclass
class Entry:
    key: str  # özgün anahtar (noktalı)
    norm: str  # karşılaştırma için normalize edilmiş anahtar
    value: str
    line: int


def normalize(key: str) -> str:
    return re.sub(r"[-_]", "", key.lower())


# ---------------------------------------------------------------- ayrıştırma

def _flatten_yaml_node(node, prefix, out):
    if isinstance(node, yaml.MappingNode):
        for k, v in node.value:
            key = f"{prefix}.{k.value}" if prefix else str(k.value)
            if isinstance(v, yaml.ScalarNode):
                out.append(Entry(key, normalize(key), str(v.value), k.start_mark.line + 1))
            elif isinstance(v, yaml.SequenceNode):
                vals = [str(i.value) for i in v.value if isinstance(i, yaml.ScalarNode)]
                out.append(Entry(key, normalize(key), ",".join(vals), k.start_mark.line + 1))
                for i in v.value:
                    if isinstance(i, yaml.MappingNode):
                        _flatten_yaml_node(i, key, out)
            else:
                _flatten_yaml_node(v, key, out)


def parse_yaml(text: str) -> list[list[Entry]]:
    """Çok belgeli YAML: her belge ayrı liste."""
    docs = []
    for node in yaml.compose_all(text, Loader=yaml.SafeLoader):
        out: list[Entry] = []
        if node is not None:
            _flatten_yaml_node(node, "", out)
        docs.append(out)
    return docs


def parse_properties(text: str) -> list[list[Entry]]:
    out: list[Entry] = []
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        raw = lines[i]
        start = i + 1
        s = raw.strip()
        while s.endswith("\\") and i + 1 < len(lines):  # devam satırları
            i += 1
            s = s[:-1] + lines[i].strip()
        i += 1
        if not s or s[0] in "#!":
            continue
        m = re.match(r"([^=:\s]+)\s*[=:]\s*(.*)$", s)
        if m:
            out.append(Entry(m.group(1), normalize(m.group(1)), m.group(2).strip(), start))
    return [out]


def find_config_files(project_dir: Path) -> list[Path]:
    res = project_dir / "src" / "main" / "resources"
    files: list[Path] = []
    if res.is_dir():
        for g in CONFIG_GLOBS:
            files.extend(sorted(res.glob(g)))
    return files


def profile_of(path: Path) -> str:
    m = re.match(r"(?:application|bootstrap)-(.+)\.(?:ya?ml|properties)$", path.name)
    return m.group(1) if m else "default"


# ---------------------------------------------------------------- kurallar

def _get(entries, norm_key):
    nk = normalize(norm_key)
    return next((e for e in entries if e.norm == nk), None)


def _with_prefix(entries, prefix):
    np = normalize(prefix) + "."
    return [e for e in entries if e.norm.startswith(np)]


def _is_false(v: str | None) -> bool:
    return v is not None and v.strip().lower() == "false"


def _split(v: str | None) -> list[str]:
    return [x.strip() for x in (v or "").split(",") if x.strip()]


def _occ(rel, entries):
    seen, out = set(), []
    for e in sorted(entries, key=lambda e: e.line):
        if e.line not in seen:
            seen.add(e.line)
            out.append(Occurrence(rel, e.line))
    return out


def _bundles(entries):
    """spring.ssl.bundle.{jks,pem}.<ad> -> o bundle'a ait girdiler."""
    out: dict[str, list[Entry]] = {}
    for e in entries:
        m = re.match(r"spring\.ssl\.bundle\.(jks|pem)\.([^.]+)\.", e.key)
        if m:
            out.setdefault(m.group(2), []).append(e)
    return out


def _bundle_finding(rel, name, ents, profile, used_by):
    attrs = {"bundle": name, "profile": profile, "used-by": used_by}
    for e in ents:
        tail = e.key.split(f".{name}.", 1)[1]
        attrs[tail] = e.value
    return CryptoFinding(
        name=f"SSL bundle '{name}'", asset_type="related-crypto-material", usage_type="KE", source="config",
        definition="config", component="spring-boot", occurrences=_occ(rel, ents), attributes=attrs)


def scan_entries(rel: str, entries: list[Entry], profile: str) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    bundles = _bundles(entries)
    used_bundles: dict[str, str] = {}

    # 1) Gömülü sunucu TLS'i
    ssl = _with_prefix(entries, "server.ssl")
    enabled = _get(entries, "server.ssl.enabled")
    if ssl and not _is_false(enabled.value if enabled else None):
        bundle = _get(entries, "server.ssl.bundle")
        attrs = {"profile": profile, "endpoint": "server"}
        for k in ["enabled-protocols", "protocol", "ciphers", "key-store", "key-store-type", "key-alias",
                  "trust-store", "trust-store-type", "client-auth", "certificate", "certificate-private-key"]:
            e = _get(entries, f"server.ssl.{k}")
            if e:
                attrs[k] = e.value
        if bundle:
            attrs["bundle"] = bundle.value
            used_bundles[bundle.value] = "server.ssl.bundle"
        if "${" in " ".join(attrs.values()):
            attrs["unresolved-placeholders"] = "true"
        findings.append(CryptoFinding(
            name="TLS (gömülü sunucu)", asset_type="protocol", usage_type="KE", source="config",
            definition="config", component="spring-boot", occurrences=_occ(rel, ssl),
            algorithms=_split(attrs.get("ciphers")), attributes=attrs))

    # 2) OAuth2 Resource Server JWT
    jwt = _with_prefix(entries, "spring.security.oauth2.resourceserver.jwt")
    if jwt:
        algs = _get(entries, "spring.security.oauth2.resourceserver.jwt.jws-algorithms")
        attrs = {"profile": profile}
        for k in ["jwk-set-uri", "issuer-uri", "public-key-location"]:
            e = _get(entries, f"spring.security.oauth2.resourceserver.jwt.{k}")
            if e:
                attrs[k] = e.value
        if algs:
            findings.append(CryptoFinding(
                name="JWT imza doğrulama (resource server)", asset_type="algorithm", usage_type="SIG",
                source="config", definition="config", component="spring-security-oauth2-jose",
                occurrences=_occ(rel, [algs]), algorithms=_split(algs.value), attributes=attrs))
        else:
            anchor = [e for e in jwt if any(e.norm.endswith(normalize(k)) for k in
                                            ["jwk-set-uri", "issuer-uri", "public-key-location"])]
            if anchor:
                findings.append(CryptoFinding(
                    name="JWT imza doğrulama (resource server, örtük algoritma)", asset_type="algorithm",
                    usage_type="SIG", source="config", definition="config", component="spring-security-oauth2-jose",
                    occurrences=_occ(rel, anchor), algorithms=[JWT_DEFAULT_ALG], attributes=attrs, implicit=True))

    # 3) Kafka istemcisi
    for pfx in KAFKA_CLIENT_PREFIXES:
        proto = _get(entries, f"{pfx}.security.protocol")
        kssl = [e for e in _with_prefix(entries, f"{pfx}.ssl")]
        if pfx == "spring.kafka":  # alt istemcilerin ssl ayarlarını üst seviyeye sayma
            kssl = [e for e in kssl if not any(e.norm.startswith(normalize(p) + ".") for p in KAFKA_CLIENT_PREFIXES[1:])]
        props = _with_prefix(entries, f"{pfx}.properties")
        p_ssl = [e for e in props if re.search(r"\.ssl\.", e.key) or e.key.endswith(".security.protocol")]
        p_sasl = [e for e in props if e.key.endswith("sasl.mechanism")]
        proto_val = (proto.value if proto else "").upper()
        for e in p_sasl:  # SASL mekanizması TLS'ten bağımsız raporlanır (SASL_PLAINTEXT dahil)
            findings.append(CryptoFinding(
                name=f"SASL {e.value} (Kafka)", asset_type="algorithm", usage_type="SYM", source="config",
                definition="config", component="kafka-clients", occurrences=_occ(rel, [e]),
                algorithms=[e.value], attributes={"profile": profile, "client": pfx}))
        if not proto and not kssl and not p_ssl:
            continue
        if proto_val and "SSL" not in proto_val and not kssl and not p_ssl:
            continue  # PLAINTEXT / SASL_PLAINTEXT: TLS yok
        attrs = {"profile": profile, "client": pfx}
        if proto:
            attrs["security.protocol"] = proto.value
        for e in kssl:
            attrs[e.key[len(pfx) + 1:]] = e.value
        bundle = _get(entries, f"{pfx}.ssl.bundle")
        if bundle:
            used_bundles[bundle.value] = f"{pfx}.ssl.bundle"
        main_occ = ([proto] if proto else []) + kssl
        if main_occ or p_ssl:
            for e in p_ssl:
                attrs[e.key[len(pfx) + len(".properties."):]] = e.value
            findings.append(CryptoFinding(
                name=f"TLS (Kafka istemcisi, {pfx})", asset_type="protocol", usage_type="KE", source="config",
                definition="config", component="kafka-clients", occurrences=_occ(rel, main_occ + p_ssl),
                algorithms=_split(attrs.get("ssl.cipher.suites")), attributes=attrs))

    # 4) SSL bundle tanımları
    for name, ents in bundles.items():
        findings.append(_bundle_finding(rel, name, ents, profile, used_bundles.get(name, "")))
    return findings


def scan(project_dir: Path) -> tuple[list[CryptoFinding], list[str]]:
    project_dir = Path(project_dir)
    findings: list[CryptoFinding] = []
    notes: list[str] = []
    for f in find_config_files(project_dir):
        rel = f.relative_to(project_dir).as_posix()
        text = f.read_text(encoding="utf-8")
        try:
            docs = parse_properties(text) if f.suffix == ".properties" else parse_yaml(text)
        except yaml.YAMLError as ex:
            notes.append(f"{rel}: YAML ayrıştırılamadı ({ex.__class__.__name__}); atlandı.")
            continue
        for entries in docs:
            prof = profile_of(f)
            act = _get(entries, "spring.config.activate.on-profile")
            if act:
                prof = act.value
            findings.extend(scan_entries(rel, entries, prof))
    return findings, notes
