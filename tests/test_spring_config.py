"""Konfigürasyon tarayıcısı testleri.

İki grup: (1) benchmark dosyaları (fixtures/bench), (2) benchmark'ta OLMAYAN varyasyonlar
(aşırı uyumu sınamak için: camelCase anahtarlar, çok belgeli YAML, producer/consumer ayarları,
TLS'siz Kafka, properties devam satırları, liste biçiminde değerler).
"""
import tempfile
import textwrap
import unittest
from pathlib import Path

from pqplan.scanners import spring_config as sc

FIX = Path(__file__).parent / "fixtures" / "bench"


def scan_text(files: dict[str, str]):
    with tempfile.TemporaryDirectory() as d:
        res = Path(d) / "src" / "main" / "resources"
        res.mkdir(parents=True)
        for name, text in files.items():
            (res / name).write_text(textwrap.dedent(text), encoding="utf-8")
        findings, notes = sc.scan(Path(d))
        return findings, notes


class Bench(unittest.TestCase):
    def setUp(self):
        self.f, self.notes = sc.scan(FIX)

    def by_file(self, name):
        return [x for x in self.f if any(o.location.endswith(name) for o in x.occurrences)]

    def test_server_tls_disabled_is_not_reported(self):  # N-01
        self.assertEqual(self.by_file("application-dev.yml"), [])

    def test_commented_and_unrelated_keys_ignored(self):  # N-02, N-08
        lines = {o.line for x in self.by_file("application.yml") for o in x.occurrences}
        text = (FIX / "src/main/resources/application.yml").read_text(encoding="utf-8").split("\n")
        for ln in lines:
            self.assertNotIn("PS512", text[ln - 1])
            self.assertNotIn("backoff-algorithm", text[ln - 1])

    def test_implicit_rs256(self):  # C-OA-02
        f = self.by_file("application-idp.yml")
        self.assertEqual(len(f), 1)
        self.assertTrue(f[0].implicit)
        self.assertEqual(f[0].algorithms, ["RS256"])

    def test_bundle_linked(self):  # C-TLS-04, C-KAF-04
        bundles = {x.attributes["bundle"]: x for x in self.f if x.name.startswith("SSL bundle")}
        self.assertEqual(bundles["web-server"].attributes["used-by"], "server.ssl.bundle")
        self.assertEqual(bundles["kafka-client"].attributes["used-by"], "spring.kafka.ssl.bundle")

    def test_keystore_linked_to_tls(self):
        tls = [x for x in self.by_file("application.yml") if x.name == "TLS (gömülü sunucu)"][0]
        self.assertEqual(tls.attributes["key-store"], "classpath:tls/p12/server.p12")
        self.assertEqual(tls.attributes["key-store-type"], "PKCS12")


class Variants(unittest.TestCase):
    def test_camel_case_relaxed_binding(self):
        f, _ = scan_text({"application.yml": """
            server:
              ssl:
                keyStore: classpath:ks.p12
                keyStoreType: PKCS12
                enabledProtocols: TLSv1.3
            """})
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].attributes.get("key-store-type"), "PKCS12")

    def test_multi_document_profiles(self):
        f, _ = scan_text({"application.yml": """
            spring:
              application:
                name: x
            ---
            spring:
              config:
                activate:
                  on-profile: prod
            server:
              ssl:
                enabled: true
                key-store: /etc/ks.p12
            """})
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].attributes["profile"], "prod")

    def test_kafka_plaintext_is_not_tls(self):
        f, _ = scan_text({"application.yml": """
            spring:
              kafka:
                bootstrap-servers: k:9092
                security:
                  protocol: PLAINTEXT
            """})
        self.assertEqual(f, [])

    def test_kafka_sasl_plaintext_reports_only_sasl(self):
        f, _ = scan_text({"application.properties": """
            spring.kafka.security.protocol=SASL_PLAINTEXT
            spring.kafka.properties.sasl.mechanism=SCRAM-SHA-256
            """})
        self.assertEqual([x.name for x in f], ["SASL SCRAM-SHA-256 (Kafka)"])

    def test_kafka_producer_level(self):
        f, _ = scan_text({"application.yml": """
            spring:
              kafka:
                producer:
                  security:
                    protocol: SSL
                  ssl:
                    trust-store-location: classpath:ts.p12
            """})
        self.assertEqual(len(f), 1)
        self.assertIn("spring.kafka.producer", f[0].name)

    def test_properties_continuation_and_colon(self):
        f, _ = scan_text({"application.properties": """
            server.ssl.key-store: classpath:ks.p12
            server.ssl.ciphers=TLS_AES_256_GCM_SHA384,\\
                TLS_AES_128_GCM_SHA256
            """})
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].algorithms, ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"])

    def test_yaml_list_algorithms(self):
        f, _ = scan_text({"application.yml": """
            spring:
              security:
                oauth2:
                  resourceserver:
                    jwt:
                      jwk-set-uri: https://idp/jwks
                      jws-algorithms:
                        - ES256
                        - PS256
            """})
        self.assertEqual(f[0].algorithms, ["ES256", "PS256"])
        self.assertFalse(f[0].implicit)

    def test_no_resources_dir(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(sc.scan(Path(d)), ([], []))

    def test_broken_yaml_is_noted_not_fatal(self):
        f, notes = scan_text({"application.yml": "server:\n  ssl: [unclosed\n"})
        self.assertEqual(f, [])
        self.assertTrue(notes)


if __name__ == "__main__":
    unittest.main()
