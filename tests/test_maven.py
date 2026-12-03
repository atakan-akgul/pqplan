import json
import tempfile
import unittest
from pathlib import Path

from pqplan import cli
from pqplan.cbom import build_cbom
from pqplan.scanners import maven

FIX = Path(__file__).parent / "fixtures" / "bench"


class TreeParsing(unittest.TestCase):
    def test_transitive_path(self):
        nodes = {f"{n.group}:{n.artifact}": n for n in maven.parse_dependency_tree(FIX / "dependency-tree.txt")}
        nimbus = nodes["com.nimbusds:nimbus-jose-jwt"]
        self.assertEqual(nimbus.version, "10.9.1")
        self.assertGreater(nimbus.depth, 1)
        self.assertIn("org.springframework.boot:spring-boot-starter-security-oauth2-resource-server", nimbus.path)
        self.assertEqual(nodes["org.bouncycastle:bcpkix-jdk18on"].scope, "test")


class PomParsing(unittest.TestCase):
    def test_property_resolution_and_lines(self):
        pom = maven.parse_pom(FIX / "pom.xml")
        deps = {d.artifact: d for d in pom.dependencies}
        self.assertEqual(deps["jjwt-api"].version, "0.13.0")
        self.assertEqual(deps["bcprov-jdk18on"].version, "1.85")
        self.assertEqual(deps["bcpkix-jdk18on"].scope, "test")
        self.assertEqual(pom.parent.version, "4.2.0")
        text = (FIX / "pom.xml").read_text(encoding="utf-8").split("\n")
        self.assertIn("jjwt-api", text[deps["jjwt-api"].line - 1])


class Scan(unittest.TestCase):
    def test_with_tree(self):
        r = maven.scan(FIX, dep_tree=FIX / "dependency-tree.txt")
        ids = {l.artifact: l for l in r.libraries}
        for a in ["jjwt-api", "jjwt-impl", "nimbus-jose-jwt", "bcprov-jdk18on", "kafka-clients",
                  "spring-security-crypto", "spring-security-oauth2-jose", "tomcat-embed-core", "spring-boot"]:
            self.assertIn(a, ids, a)
        self.assertNotIn("bcpkix-jdk18on", ids)  # yalnızca test kapsamı (N-05)
        self.assertEqual(sorted(x.artifact for x in r.excluded), ["bcpkix-jdk18on", "bcutil-jdk18on"])  # bcutil, bcpkix üzerinden test kapsamında
        self.assertFalse(ids["nimbus-jose-jwt"].direct)
        self.assertTrue(ids["jjwt-api"].direct)
        self.assertEqual(ids["jjwt-api"].declared_in, "pom.xml")

    def test_without_tree_only_direct(self):
        r = maven.scan(FIX)
        arts = {l.artifact for l in r.libraries}
        self.assertIn("jjwt-api", arts)
        self.assertIn("bcprov-jdk18on", arts)
        self.assertIn("spring-boot", arts)  # parent'tan
        self.assertNotIn("nimbus-jose-jwt", arts)  # geçişli; ağaç olmadan görünmez
        self.assertTrue(r.notes)

    def test_cbom_shape(self):
        bom = build_cbom(maven.scan(FIX, dep_tree=FIX / "dependency-tree.txt"))
        self.assertEqual(bom["specVersion"], "1.6")
        refs = [c["bom-ref"] for c in bom["components"]]
        self.assertEqual(len(refs), len(set(refs)))
        self.assertIn("pkg:maven/com.nimbusds/nimbus-jose-jwt@10.9.1", refs)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            rc = cli.main(["scan", str(FIX), "--dep-tree", str(FIX / "dependency-tree.txt"), "--out", d])
            self.assertEqual(rc, 0)
            bom = json.loads((Path(d) / "cbom.json").read_text(encoding="utf-8"))
            self.assertTrue(bom["components"])


if __name__ == "__main__":
    unittest.main()
