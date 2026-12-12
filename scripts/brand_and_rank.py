#!/usr/bin/env python3
"""Build V2Ray subscriptions from an upstream snapshot."""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import ipaddress
import json
import os
import re
import socket
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

from country_catalog import Country, country_from_filename

ROOT = Path(__file__).resolve().parents[1]
COUNTRY_DIR = ROOT / "Countries"
ALL_CONFIGS = ROOT / "all_configs.txt"
DIRECTORY_FILE = ROOT / "COUNTRY_SUBSCRIPTIONS.md"
RAW_BASE = "https://raw.githubusercontent.com/ziaistan-official/v2ray-configs/main"
TIMEOUT_SECONDS = float(os.environ.get("PROBE_TIMEOUT_SECONDS", "2.5"))
WORKERS = int(os.environ.get("PROBE_WORKERS", "48"))

PROTOCOLS = {"vless", "vmess", "ss", "trojan"}
FEED_DIRS = ("Protocols", "Subscriptions")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.I | re.ASCII)
SS_METHOD = re.compile(r"[a-zA-Z0-9_-]+")
BAD_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
SUB_DELIMS = "!$&'()*+,;="


def _decode_base64(value: str) -> str:
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True).decode("utf-8")


def _decode_vmess(payload: str) -> dict | None:
    try:
        obj = json.loads(_decode_base64(payload))
        return obj if isinstance(obj, dict) else None
    except (ValueError, RecursionError):
        return None


def _target(host: str | None, port: int | str | None) -> tuple[str, int] | None:
    if not host or not re.fullmatch(r"[0-9]{1,5}", str(port)) or not 0 < int(port) <= 65535:
        return None
    host = host.removeprefix("[").removesuffix("]") if host.startswith("[") and host.endswith("]") else host
    try:
        if "%" in host:  # don't accept scoped addresses or ambiguous percent-encoded names
            return None
        host = str(ipaddress.ip_address(host))
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
        if len(host) > 254 or not all(DNS_LABEL.fullmatch(part) for part in host.rstrip(".").split(".")):
            return None
    return host, int(port)


def _uri_component(value: str, safe: str) -> str:
    """Escape raw invalid characters without changing existing percent escapes."""
    return quote(BAD_ESCAPE.sub("%25", value), safe=safe + "%")


def _authority(target: tuple[str, int]) -> str:
    host, port = target
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def fragment_name(display_name: str) -> str:
    """Keep literal UTF-8 flags like upstream, but escape URI delimiters and spaces."""
    return "".join(quote(ch, safe="") if ch.isascii() or ch.isspace() else ch for ch in display_name)


@dataclass(frozen=True)
class ShareLink:
    target: tuple[str, int]
    name: str
    uri: str
    vmess: dict | None = None

    @property
    def identity(self) -> str:
        if self.vmess is None:
            return self.uri
        settings = {key: value for key, value in self.vmess.items() if key != "ps"}
        return "vmess-json:" + json.dumps(settings, sort_keys=True, separators=(",", ":"))

    def branded(self, name: str) -> str:
        if self.vmess is not None:
            obj = {**self.vmess, "ps": name}
            encoded = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            return "vmess://" + base64.b64encode(encoded).decode("ascii")
        return self.uri + "#" + fragment_name(name)


def _parse_ss(body: str, fragment: str) -> ShareLink | None:
    # SIP002, raw method:password links, and legacy base64(method:password@host:port).
    # A raw credential can contain '/', '=' or '@', so split at the last '@'
    # before asking a URL parser to inspect the address. Output SIP002 for all three.
    authority, query_sep, query = body.partition("?")
    userinfo, at, address = authority.rpartition("@")
    if not at:
        userinfo, at, address = _decode_base64(authority).rpartition("@")
        if not at or query_sep:
            return None
        method, colon, password = userinfo.partition(":")
        method = method.lower()  # V2RayNG's legacy parser does this as well
    else:
        userinfo = unquote(userinfo, errors="strict")
        if ":" not in userinfo:
            userinfo = _decode_base64(userinfo)
        method, colon, password = userinfo.partition(":")
    if not colon or not SS_METHOD.fullmatch(method) or (not password and method not in {"none", "plain"}):
        return None

    server = urlsplit("//" + address)
    target = _target(server.hostname, server.port)
    if target is None or server.username is not None or server.path not in {"", "/"} or server.query or server.fragment:
        return None
    # Use percent-encoded plain credentials for AEAD-2022 (SIP002); otherwise
    # match V2RayNG's exporter and use URL-safe base64 for the entire userinfo.
    if method.startswith("2022-"):
        userinfo = quote(method, safe="") + ":" + quote(password, safe="")
    else:
        userinfo = base64.urlsafe_b64encode(f"{method}:{password}".encode("utf-8")).decode("ascii").rstrip("=")
    query = _uri_component(query, SUB_DELIMS + ":@/?")
    return ShareLink(target, unquote(fragment), f"ss://{userinfo}@{_authority(target)}{server.path}{query_sep}{query}")


def parse_link(line: str) -> ShareLink | None:
    scheme, separator, payload = line.strip().partition("://")
    scheme = scheme.lower()
    if not separator or scheme not in PROTOCOLS:
        return None
    body, _, fragment = payload.partition("#")
    try:
        if scheme == "ss":
            return _parse_ss(body, fragment)
        if scheme == "vmess" and "@" not in body:
            obj = _decode_vmess(body)
            if not obj or not all(isinstance(obj.get(k), str) and obj[k].strip() for k in ("add", "id", "net")):
                return None
            target = _target(obj["add"], obj.get("port"))
            name = obj.get("ps")
            return ShareLink(target, name if isinstance(name, str) else "", "", obj) if target else None

        authority_and_path, query_sep, query = body.partition("?")
        authority, path_sep, path = authority_and_path.partition("/")
        userinfo, at, address = authority.rpartition("@")
        if not at or not userinfo:
            return None
        parts = urlsplit("//" + address)
        target = _target(parts.hostname, parts.port)
        if target is None:
            return None
        if scheme == "vless" and not query:
            query_sep, query = "?", "encryption=none"
        # V2RayNG currently chooses URI-style VMess on '?' and '&'.
        if scheme == "vmess" and "&" not in query:
            return None
        userinfo = _uri_component(userinfo, SUB_DELIMS + ":")
        path = _uri_component(path, SUB_DELIMS + ":@/")
        query = _uri_component(query, SUB_DELIMS + ":@/?")
        uri = f"{scheme}://{userinfo}@{_authority(target)}{path_sep}{path}{query_sep}{query}"
        return ShareLink(target, unquote(fragment), uri)
    except ValueError:
        return None


def endpoint(line: str) -> tuple[str, int] | None:
    link = parse_link(line)
    return link.target if link else None


def with_name(line: str, display_name: str) -> str:
    link = parse_link(line)
    if link is None:
        raise ValueError("unsupported or malformed share link")
    return link.branded(display_name)


def _is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def probe(target: tuple[str, int]) -> float:
    """Measure TCP connect time to public endpoints; don't send proxy traffic."""
    try:
        addresses = socket.getaddrinfo(*target, type=socket.SOCK_STREAM)
        deadline = time.monotonic() + TIMEOUT_SECONDS
        for family, sock_type, protocol, _, address in addresses:
            if not _is_public(address[0]):
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                with socket.socket(family, sock_type, protocol) as stream:
                    stream.settimeout(remaining)
                    started = time.perf_counter()
                    stream.connect(address)
                    return (time.perf_counter() - started) * 1000
            except OSError:
                continue
    except (OSError, ValueError):
        pass
    return float("inf")


def _directory(countries: list[Country]) -> str:
    lines = [
        "# V2RayNG country subscriptions",
        "",
        "In V2RayNG, open **Subscription group settings → +**. Copy the **Remark** and **Subscription URL** into separate fields, save, then tap **Update subscription**.",
        "Use individual countries or the [combined feed](" + RAW_BASE + "/all_configs.txt), not both.",
        "",
        "| Remark | Subscription URL |",
        "| --- | --- |",
    ]
    for country in countries:
        url = f"{RAW_BASE}/Countries/{quote(country.filename, safe='')}"
        lines.append(f"| {country.remark} | <{url}> |")
    return "\n".join(lines) + "\n"


def _country_order(country: Country) -> tuple[str, str]:
    return country.name.casefold(), country.code


def _feed_files(directory: Path) -> list[Path]:
    if not directory.is_dir() or directory.is_symlink():
        raise SystemExit(f"Missing feed directory: {directory}")
    return sorted(file for file in directory.glob("*.txt") if file.is_file() and not file.is_symlink())


def _rows(file: Path):
    for raw in file.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            yield line


def _publish(directory: Path, feeds: dict[str, str]) -> None:
    if directory.is_symlink():
        raise SystemExit(f"Not a regular directory: {directory}")
    directory.mkdir(parents=True, exist_ok=True)
    for name, body in feeds.items():
        path = directory / name
        if path.is_symlink():
            raise SystemExit(f"Not a regular feed: {path}")
        path.write_text(body, encoding="utf-8", newline="\n")
    for path in directory.glob("*.txt"):
        if path.name not in feeds and (path.is_file() or path.is_symlink()):
            path.unlink()


class CountryIndex:
    def __init__(self):
        self.by_link: dict[str, set[Country]] = defaultdict(set)
        self.by_endpoint: dict[tuple[str, int], set[Country]] = defaultdict(set)

    def add(self, link: ShareLink, country: Country) -> None:
        self.by_link[link.identity].add(country)
        self.by_endpoint[link.target].add(country)

    def match(self, link: ShareLink) -> Country | None:
        # An exact match beats other links at a shared host and port. A conflicting
        # exact match cannot be resolved by falling back to the endpoint.
        matches = self.by_link.get(link.identity) or self.by_endpoint.get(link.target)
        return next(iter(matches)) if matches and len(matches) == 1 else None


def publish_extra_feeds(source: Path, destination: Path, locations: CountryIndex) -> None:
    for section in FEED_DIRS:
        files = _feed_files(source / section)
        if not files:
            raise SystemExit(f"No subscriptions in {section}")
        feeds = {}
        totals: Counter[str] = Counter()
        for file in files:
            rows: dict[str, str] = {}
            counts: Counter[str] = Counter()
            for line in _rows(file):
                counts["source"] += 1
                link = parse_link(line)
                scheme = line.partition("://")[0].lower()
                if link is None or (section == "Protocols" and scheme != file.stem):
                    counts["malformed"] += 1
                    continue
                identity = link.identity
                country = locations.match(link)
                if country is None:
                    counts["unlocated"] += 1
                    continue
                if identity in rows:
                    counts["duplicate"] += 1
                    continue
                rows[identity] = link.branded(country.remark)
            counts["published"] = len(rows)
            feeds[file.name] = "".join(line + "\n" for line in rows.values())
            print(
                f"{section}/{file.name}: {counts['published']}/{counts['source']} published; "
                f"{counts['unlocated']} without a clear country, {counts['malformed']} malformed or unsupported, "
                f"{counts['duplicate']} duplicates"
            )
            totals.update(counts)
        if not totals["published"]:
            raise SystemExit(f"No usable links with a recognized country across {section}; refusing to publish empty feeds.")
        _publish(destination / section, feeds)
        print(f"{section}: published {totals['published']} links in {len(files)} feeds; omitted {totals['unlocated']} without a clear country.")


def process(source_dir: Path, workers: int = WORKERS, *, locations: CountryIndex | None = None) -> dict[str, int]:
    groups: dict[Country, dict[str, tuple[str, int]]] = {}
    rejected: Counter[str] = Counter()
    unlocated = accepted = 0
    for file in _feed_files(source_dir):
        country = country_from_filename(file.name)
        if country is None:
            skipped = sum(1 for _ in _rows(file))
            unlocated += skipped
            print(f"Countries/{file.name}: skipped {skipped} rows (no recognized country).")
            continue
        for line in _rows(file):
            link = parse_link(line)
            if link is None:
                scheme = line.partition("://")[0].lower()
                rejected[scheme if scheme in PROTOCOLS else "other"] += 1
                continue
            accepted += 1
            groups.setdefault(country, {}).setdefault(link.branded(country.remark), link.target)
            if locations is not None:
                locations.add(link, country)
    if not groups:
        raise SystemExit("No usable links with a recognized country; refusing to replace existing subscriptions.")

    # Probe each distinct endpoint once, then reuse the measurement in every country.
    targets = list(dict.fromkeys(target for links in groups.values() for target in links.values()))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        timings = dict(zip(targets, pool.map(probe, targets)))

    countries = sorted(groups, key=_country_order)
    feeds = {}
    for country in countries:
        links = groups[country]
        ordered = sorted(links, key=lambda line: timings[links[line]])
        feeds[country.filename] = "\n".join(ordered) + "\n"
    _publish(COUNTRY_DIR, feeds)
    ALL_CONFIGS.write_text("".join(feeds.values()), encoding="utf-8", newline="\n")
    DIRECTORY_FILE.write_text(_directory(countries), encoding="utf-8", newline="\n")

    print("Skipped malformed/unsupported located links by scheme: " + str(dict(sorted(rejected.items()))))
    return {
        "files": len(countries),
        "proxies": accepted,
        "unique": sum(len(links) for links in groups.values()),
        "endpoints": len(timings),
        "reachable": sum(latency != float("inf") for latency in timings.values()),
        "unusable": sum(rejected.values()),
        "unlocated": unlocated,
    }


def _published_rows(file: Path, body: bytes, *, allow_empty: bool = False) -> list[str]:
    if allow_empty and not body:
        return []
    if not body.endswith(b"\n") or b"\r" in body or body.startswith(b"\xef\xbb\xbf"):
        raise SystemExit(f"Expected a UTF-8 feed with LF line endings: {file.parent.name}/{file.name}")
    rows = body.decode("utf-8")[:-1].split("\n")
    if len(set(rows)) != len(rows):
        raise SystemExit(f"Duplicate share links: {file.parent.name}/{file.name}")
    return rows


def validate_outputs(locations: CountryIndex | None = None) -> int:
    """Verify every row has its file's exact flag and remark, without printing share links."""
    feeds = {}
    total = 0
    for file in _feed_files(COUNTRY_DIR):
        country = country_from_filename(file.name)
        if country is None or file.name != country.filename:
            raise SystemExit(f"Unexpected country subscription: {file.name}")
        body = file.read_bytes()
        lines = _published_rows(file, body)
        for number, line in enumerate(lines, 1):
            link = parse_link(line)
            if link is None or link.name != country.remark or link.branded(country.remark) != line:
                raise SystemExit(f"Incorrect country remark or share link in {file.name} at line {number}.")
            if locations is not None:
                locations.add(link, country)
        print(f"Countries/{file.name}: {len(lines)}/{len(lines)} country remarks verified.")
        feeds[country] = body
        total += len(lines)
    if not feeds:
        raise SystemExit("No country subscriptions to verify.")
    countries = sorted(feeds, key=_country_order)
    if ALL_CONFIGS.read_bytes() != b"".join(feeds[country] for country in countries):
        raise SystemExit("Combined feed does not match the country subscriptions in alphabetical order.")
    if DIRECTORY_FILE.read_text(encoding="utf-8") != _directory(countries):
        raise SystemExit("Country subscription directory does not match the published feeds.")
    print(f"all_configs.txt: {total}/{total} country remarks verified ({len(feeds)} countries and territories).")
    return total


def validate_extra_feeds(root: Path, locations: CountryIndex) -> dict[str, int]:
    counts = {}
    for section in FEED_DIRS:
        files = _feed_files(root / section)
        if not files:
            raise SystemExit(f"No subscriptions in {section}")
        if section == "Protocols" and {file.stem for file in files} != PROTOCOLS:
            raise SystemExit("Protocol feeds do not cover the supported protocols.")
        total = 0
        for file in files:
            rows = _published_rows(file, file.read_bytes(), allow_empty=True)
            for number, line in enumerate(rows, 1):
                link = parse_link(line)
                country = locations.match(link) if link is not None else None
                if (
                    country is None or link.name != country.remark or link.branded(country.remark) != line
                    or (section == "Protocols" and line.partition("://")[0] != file.stem)
                ):
                    raise SystemExit(f"Invalid share link or remark in {section}/{file.name} at line {number}.")
            print(f"{section}/{file.name}: {len(rows)}/{len(rows)} country remarks verified.")
            total += len(rows)
        print(f"{section}: {total}/{total} country remarks verified in {len(files)} feeds.")
        counts[section] = total
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--upstream", type=Path, help="Upstream checkout with Countries, Protocols, and Subscriptions")
    mode.add_argument("--validate-only", action="store_true", help="Verify published feeds without probing")
    parser.add_argument("--workers", type=int, default=WORKERS)
    args = parser.parse_args()
    locations = CountryIndex()
    if args.validate_only:
        count = validate_outputs(locations)
        extras = validate_extra_feeds(ROOT, locations)
        summary = (
            f"Verified every country remark: {count:,} country entries, {count:,} combined entries, "
            f"{extras['Protocols']:,} protocol entries, and {extras['Subscriptions']:,} mixed subscription entries."
        )
        print(summary)
        if path := os.environ.get("GITHUB_STEP_SUMMARY"):
            with Path(path).open("a", encoding="utf-8") as output:
                output.write(summary + "\n")
        return
    if args.workers < 1:
        parser.error("--workers must be at least 1")
    stats = process(args.upstream / "Countries", args.workers, locations=locations)
    print(
        "Country feeds: {files}; links: {unique}; endpoints: {endpoints}; TCP reachable: {reachable}; "
        "malformed/unsupported rows skipped: {unusable}; unlocated rows omitted: {unlocated}".format(**stats)
    )
    publish_extra_feeds(args.upstream, ROOT, locations)


if __name__ == "__main__":
    main()
