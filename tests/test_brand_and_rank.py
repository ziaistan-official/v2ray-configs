import base64
import json
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import brand_and_rank as app  # noqa: E402

LABEL = "Ziaistan 🇵🇰 Pakistan"


def vmess_link(config):
    return "vmess://" + base64.b64encode(json.dumps(config).encode()).decode()


class BrandingTests(unittest.TestCase):
    def test_vless_fragment_and_preserve_parameters(self):
        uri = "vless://id@example.net:443?security=tls&path=%2Ftest&host=example.net"
        original = uri + "#Old+provider+remark"
        self.assertEqual(app.endpoint(original), ("example.net", 443))
        self.assertEqual(app.with_name(original, LABEL), uri + "#Ziaistan%20🇵🇰%20Pakistan")
        self.assertEqual(unquote(urlsplit(app.with_name(original, LABEL)).fragment), LABEL)

    def test_vless_missing_query_gets_default_encryption(self):
        self.assertEqual(
            app.with_name("vless://id@example.net:443#old", LABEL),
            "vless://id@example.net:443?encryption=none#Ziaistan%20🇵🇰%20Pakistan",
        )

    def test_uri_repairs_raw_reserved_characters_without_double_encoding(self):
        raw = 'trojan://p@ss@example.net:443?path=/a%2Fb|c&extra={"a":100%}&plus=a+b#old'
        expected = 'trojan://p%40ss@example.net:443?path=/a%2Fb%7Cc&extra=%7B%22a%22:100%25%7D&plus=a+b'
        self.assertEqual(app.with_name(raw, LABEL), expected + "#Ziaistan%20🇵🇰%20Pakistan")
        self.assertEqual(app.endpoint(raw), ("example.net", 443))

    def test_vmess_json_preserves_every_other_field(self):
        config = {"add": "node.example", "port": "1443", "id": "123", "net": "ws", "ps": "old", "path": "/test"}
        link = vmess_link(config)
        self.assertEqual(app.endpoint(link), ("node.example", 1443))
        rewritten = app.with_name(link, LABEL)
        actual = json.loads(base64.b64decode(rewritten.split("://", 1)[1]))
        self.assertEqual(actual, {**config, "ps": LABEL})

    def test_vmess_uri_uses_fragment(self):
        uri = "vmess://id@example.net:443?encryption=none&security=tls"
        self.assertEqual(app.with_name(uri + "#old", LABEL), uri + "#Ziaistan%20🇵🇰%20Pakistan")

    def test_country_names_and_flags(self):
        examples = {
            "Albania.txt": ("Albania.txt", "Ziaistan 🇦🇱 Albania"),
            "Pakistan.txt": ("Pakistan.txt", LABEL),
            "Türkiye.txt": ("Türkiye.txt", "Ziaistan 🇹🇷 Türkiye"),
            "Vietnam.txt": ("Vietnam.txt", "Ziaistan 🇻🇳 Vietnam"),
            "Bosnia_And_Herzegovina.txt": ("Bosnia_And_Herzegovina.txt", "Ziaistan 🇧🇦 Bosnia and Herzegovina"),
            "Cr.txt": ("Costa_Rica.txt", "Ziaistan 🇨🇷 Costa Rica"),
            "South_Korea.txt": ("South_Korea.txt", "Ziaistan 🇰🇷 South Korea"),
            "Nl.txt": ("The_Netherlands.txt", "Ziaistan 🇳🇱 Netherlands"),
            "Us.txt": ("United_States.txt", "Ziaistan 🇺🇸 United States"),
            "Kwt.txt": ("Kuwait.txt", "Ziaistan 🇰🇼 Kuwait"),
            "Kosovo.txt": ("Kosovo.txt", "Ziaistan 🇽🇰 Kosovo"),
            "Cote-d'Ivoire.txt": ("Côte_d'Ivoire.txt", "Ziaistan 🇨🇮 Côte d'Ivoire"),
        }
        for source, (filename, remark) in examples.items():
            with self.subTest(source=source):
                country = app.country_from_filename(source)
                self.assertEqual((country.filename, country.remark), (filename, remark))
                self.assertEqual(country, app.country_from_filename(filename))
        self.assertIsNone(app.country_from_filename("Unknown.txt"))
        self.assertIsNone(app.country_from_filename("Not_a_country.txt"))

    def test_directory_escapes_unicode_url_and_includes_exact_remark(self):
        country = app.country_from_filename("Türkiye.txt")
        directory = app._directory([country])
        self.assertIn(f"| Ziaistan 🇹🇷 Türkiye | <{app.RAW_BASE}/Countries/T%C3%BCrkiye.txt> |", directory)

    def test_shadowsocks_raw_sip002_and_legacy_converge(self):
        userinfo = "aes-256-gcm:pa/ss=w@rd"
        encoded = base64.urlsafe_b64encode(userinfo.encode()).decode().rstrip("=")
        address = "[2001:db8::1]:9443"
        legacy = base64.b64encode(f"{userinfo}@{address}".encode()).decode()
        expected = f"ss://{encoded}@{address}#Ziaistan%20🇵🇰%20Pakistan"
        for link in (f"ss://{userinfo}@{address}", f"ss://{encoded}@{address}", f"ss://{legacy}"):
            with self.subTest(link=link):
                self.assertEqual(app.endpoint(link), ("2001:db8::1", 9443))
                self.assertEqual(app.with_name(link + "#old", LABEL), expected)

    def test_shadowsocks_2022_password_and_plugin_are_preserved(self):
        uri = "ss://2022-blake3-aes-256-gcm:key%2Fkey%3D@node.example:443/?plugin=obfs-local%3Bobfs%3Dhttp"
        self.assertEqual(app.with_name(uri + "#old", LABEL), uri + "#Ziaistan%20🇵🇰%20Pakistan")

    def test_reject_malformed_or_unsupported_links(self):
        for link in (
            "https://example.net:443/#old",
            "ss://bad-encoding",
            "ss://!!!@example.net:443",
            "vless://id@example.net:99999#old",
            "trojan://id@example.net?foo=user@other.example:443",
            "vless://example.net:443#old",
            "vmess://not-json",
            vmess_link({"add": "example.net", "port": 443, "id": "123"}),
        ):
            with self.subTest(link=link):
                self.assertIsNone(app.endpoint(link))

    @patch("brand_and_rank.socket.socket")
    @patch("brand_and_rank.socket.getaddrinfo")
    def test_probe_uses_resolved_public_socket_address(self, getaddrinfo, make_socket):
        getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        ]
        stream = make_socket.return_value.__enter__.return_value
        self.assertGreaterEqual(app.probe(("example.net", 443)), 0)
        stream.connect.assert_called_once_with(("93.184.216.34", 443))
        make_socket.assert_called_once()

    def test_probe_rejects_special_ips(self):
        for address in ("127.0.0.1", "10.0.0.1", "224.1.1.1", "169.254.169.254", "::1", "::ffff:127.0.0.1"):
            with self.subTest(address=address):
                self.assertFalse(app._is_public(address))

    def test_process_sorts_per_country_merges_aliases_and_builds_combined_feed(self):
        fast = "vless://fast@node.example:443?security=tls#old"
        slow = "vless://slow@node.example:8443?security=tls#old"
        timeout = "trojan://timeout@node.example:9443?security=tls#old"
        new_country = "vless://new@kuwait.example:443?security=tls#old"
        usa = "Ziaistan 🇺🇸 United States"
        kuwait = "Ziaistan 🇰🇼 Kuwait"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            countries = root / "Countries"
            countries.mkdir()
            for stale in ("Unknown.txt", "Us.txt", "Vietnam.txt"):
                (countries / stale).write_text("stale\n", encoding="utf-8")
            inputs = {
                "Pakistan.txt": f"{slow}\n{fast}\n{fast}\nss://bad-encoding\n{timeout}\n",
                "United_States.txt": f"{slow}\n",
                "Us.txt": f"{fast}\n{slow}\n",
                "Kwt.txt": f"{new_country}\n",
                "Unknown.txt": f"{fast}\n",
                "Not_a_country.txt": f"{timeout}\n",
            }
            for filename, body in inputs.items():
                (source / filename).write_text(body, encoding="utf-8")
            combined = root / "all_configs.txt"
            directory = root / "COUNTRY_SUBSCRIPTIONS.md"
            latency = {443: 1.0, 8443: 5.0, 9443: float("inf")}
            with patch.multiple(app, COUNTRY_DIR=countries, ALL_CONFIGS=combined, DIRECTORY_FILE=directory), patch.object(
                app, "probe", side_effect=lambda target: latency[target[1]]
            ) as probe:
                locations = app.CountryIndex()
                stats = app.process(source, workers=2, locations=locations)
                self.assertEqual(app.validate_outputs(), 6)
                self.assertEqual(probe.call_count, 4)
                self.assertEqual(locations.match(app.parse_link(new_country)).remark, kuwait)

            self.assertEqual(stats["files"], 3)
            self.assertEqual(stats["unique"], 6)
            self.assertEqual(stats["unusable"], 1)
            self.assertEqual(stats["unlocated"], 2)
            self.assertEqual(stats["reachable"], 3)
            self.assertEqual({p.name for p in countries.iterdir()}, {"Kuwait.txt", "Pakistan.txt", "United_States.txt"})
            kuwait_rows = (countries / "Kuwait.txt").read_text(encoding="utf-8").splitlines()
            pakistan = (countries / "Pakistan.txt").read_text(encoding="utf-8").splitlines()
            united_states = (countries / "United_States.txt").read_text(encoding="utf-8").splitlines()
            self.assertEqual(kuwait_rows, [app.with_name(new_country, kuwait)])
            self.assertEqual(pakistan, [app.with_name(link, LABEL) for link in (fast, slow, timeout)])
            self.assertEqual(united_states, [app.with_name(link, usa) for link in (fast, slow)])
            self.assertEqual(combined.read_text(encoding="utf-8").splitlines(), kuwait_rows + pakistan + united_states)
            self.assertEqual({p.name for p in root.glob("*.txt")}, {"all_configs.txt"})
            self.assertIn(kuwait, directory.read_text(encoding="utf-8"))
            self.assertIn(usa, directory.read_text(encoding="utf-8"))
            self.assertNotIn("Countries/Us.txt", directory.read_text(encoding="utf-8"))
            for filename, body in inputs.items():
                self.assertEqual((source / filename).read_text(encoding="utf-8"), body)

    def test_validation_requires_exact_country_flag_and_feed_contents(self):
        raw = "vless://id@node.example:443?security=tls#old"
        correct = app.with_name(raw, LABEL) + "\n"
        incorrect = app.with_name(raw, "Ziaistan 🇻🇳 Vietnam") + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            country = app.country_from_filename("Pakistan.txt")
            country_feed = root / country.filename
            combined = root / "sub" / "all_configs.txt"
            combined.parent.mkdir()
            directory = root / "COUNTRY_SUBSCRIPTIONS.md"
            country_feed.write_text(incorrect, encoding="utf-8")
            combined.write_text(incorrect, encoding="utf-8")
            directory.write_text(app._directory([country]), encoding="utf-8")
            with patch.multiple(app, COUNTRY_DIR=root, ALL_CONFIGS=combined, DIRECTORY_FILE=directory):
                with self.assertRaisesRegex(SystemExit, "Incorrect country remark"):
                    app.validate_outputs()
                country_feed.write_text(correct, encoding="utf-8")
                with self.assertRaisesRegex(SystemExit, "Combined feed does not match"):
                    app.validate_outputs()
                combined.write_text(correct, encoding="utf-8")
                directory.write_text("stale\n", encoding="utf-8")
                with self.assertRaisesRegex(SystemExit, "directory does not match"):
                    app.validate_outputs()

    def test_extra_feeds_use_country_remarks_without_changing_connection_data(self):
        rows = {
            "ss": "ss://aes-256-gcm:pass@node.example:443/?plugin=obfs-local%3Bobfs%3Dhttp#old",
            "trojan": "trojan://secret@node.example:443?security=tls#old",
            "vless": "vless://id@node.example:443?path=%2FFarah_VPN&security=tls#old",
            "vmess": vmess_link({"add": "new.example", "port": "443", "id": "id", "net": "ws", "ps": "old"}),
        }
        locations = app.CountryIndex()
        pakistan = app.country_from_filename("Pakistan.txt")
        kuwait = app.country_from_filename("Kwt.txt")
        countries = {scheme: kuwait if scheme == "vmess" else pakistan for scheme in rows}
        for scheme, row in rows.items():
            locations.add(app.parse_link(row), countries[scheme])
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "upstream"
            output = Path(tmp) / "published"
            for section in ("Protocols", "Subscriptions"):
                (source / section).mkdir(parents=True)
            for scheme, row in rows.items():
                (source / "Protocols" / f"{scheme}.txt").write_text(row + "\n", encoding="utf-8")
            mixed_source = source / "Subscriptions" / "Sub1.txt"
            mixed_source.write_text("\n".join(rows.values()) + "\nss://invalid\n" + rows["vmess"] + "\n", encoding="utf-8")
            (source / "Subscriptions" / "Sub2.txt").write_text(
                "vless://id@unknown.example:443?security=tls#old\n", encoding="utf-8"
            )
            app.publish_extra_feeds(source, output, locations)
            self.assertEqual(app.validate_extra_feeds(output, locations), {"Protocols": 4, "Subscriptions": 4})
            for scheme, row in rows.items():
                actual = (output / "Protocols" / f"{scheme}.txt").read_text(encoding="utf-8").strip()
                original, rewritten = app.parse_link(row), app.parse_link(actual)
                self.assertEqual(rewritten.name, countries[scheme].remark)
                self.assertEqual(rewritten.target, original.target)
                self.assertEqual(rewritten.identity, original.identity)
                if original.vmess is not None:
                    self.assertEqual(rewritten.vmess, {**original.vmess, "ps": rewritten.name})
            mixed = output / "Subscriptions" / "Sub1.txt"
            self.assertEqual(mixed.read_text(encoding="utf-8").splitlines(), [
                app.with_name(row, countries[scheme].remark) for scheme, row in rows.items()
            ])
            self.assertEqual((output / "Subscriptions" / "Sub2.txt").read_bytes(), b"")
            for invalid in ("Ziaistan VLESS", "Ziaistan 🇰🇼 Kuwait", "Ziaistan 🇰🇼 Pakistan"):
                mixed.write_text(app.with_name(rows["vless"], invalid) + "\n", encoding="utf-8")
                with self.assertRaisesRegex(SystemExit, "Invalid share link or remark"):
                    app.validate_extra_feeds(output, locations)

    def test_index_only_uses_unambiguous_country_matches(self):
        def link(config_id, port=443):
            return app.parse_link(f"vless://{config_id}@node.example:{port}?security=tls#old")

        locations = app.CountryIndex()
        pakistan = app.country_from_filename("Pk.txt")
        kuwait = app.country_from_filename("Kwt.txt")
        locations.add(link("first"), pakistan)
        self.assertEqual(locations.match(link("different")), pakistan)
        self.assertIsNone(locations.match(link("unknown", port=80)))
        locations.add(link("second"), kuwait)
        self.assertEqual(locations.match(link("first")), pakistan)
        self.assertIsNone(locations.match(link("different")))
        locations.add(link("first"), kuwait)
        self.assertIsNone(locations.match(link("first")))

    def test_vmess_match_ignores_json_order_and_remark(self):
        original = {"id": "id", "net": "ws", "port": "443", "add": "node.example", "ps": "old"}
        other = dict(reversed(list(original.items())))
        other["ps"] = "another name"
        first, second = map(app.parse_link, (vmess_link(original), vmess_link(other)))
        self.assertEqual(first.identity, second.identity)
        other["path"] = "/new"
        self.assertNotEqual(first.identity, app.parse_link(vmess_link(other)).identity)

    def test_unlocated_only_input_does_not_replace_existing_feeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "source"
            countries = Path(tmp) / "Countries"
            source.mkdir()
            countries.mkdir()
            (source / "Unknown.txt").write_text("vless://id@example.net:443?security=tls#old\n", encoding="utf-8")
            previous = countries / "Pakistan.txt"
            previous.write_text("previous\n", encoding="utf-8")
            with patch.object(app, "COUNTRY_DIR", countries), self.assertRaisesRegex(SystemExit, "No usable links"):
                app.process(source, workers=1)
            self.assertEqual(previous.read_text(encoding="utf-8"), "previous\n")


if __name__ == "__main__":
    unittest.main()
