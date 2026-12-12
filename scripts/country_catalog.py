"""ISO country names, flag remarks, and stable subscription filenames."""

import json
import unicodedata
from dataclasses import dataclass
from pathlib import Path

ALIASES = {
    "cape verde": "CV",
    "czech republic": "CZ",
    "ivory coast": "CI",
    "macao": "MO",
    "north korea": "KP",
    "russia": "RU",
    "south korea": "KR",
    "the netherlands": "NL",
    "turkey": "TR",
    "uk": "GB",
    "vatican city": "VA",
}
DISPLAY_NAMES = {"RU": "Russia"}
FILE_STEMS = {"BA": "Bosnia_And_Herzegovina", "NL": "The_Netherlands"}


@dataclass(frozen=True)
class Country:
    code: str
    name: str

    @property
    def filename(self) -> str:
        return FILE_STEMS.get(self.code, self.name.replace(" ", "_")) + ".txt"

    @property
    def remark(self) -> str:
        flag = "".join(chr(127397 + ord(letter)) for letter in self.code)
        return f"Ziaistan {flag} {self.name}"


def _key(name: str) -> str:
    normalized = unicodedata.normalize("NFKD", name).casefold()
    normalized = "".join(ch for ch in normalized if not unicodedata.combining(ch))
    return " ".join(normalized.replace("_", " ").replace("-", " ").replace("’", "'").split())


def _catalog() -> dict[str, Country]:
    source = Path(__file__).with_name("data") / "iso3166-1.json"
    records = json.loads(source.read_text(encoding="utf-8"))["3166-1"]
    # XK is a user-assigned code in common use for Kosovo, not an ISO assignment.
    records.append({"alpha_2": "XK", "name": "Kosovo"})
    by_code = {}
    by_key = {}
    for record in records:
        code = record["alpha_2"]
        name = DISPLAY_NAMES.get(code, record.get("common_name", record["name"]))
        country = by_code[code] = Country(code, name)
        for field in ("alpha_2", "alpha_3", "numeric", "name", "common_name", "official_name"):
            if value := record.get(field):
                by_key.setdefault(_key(value), country)
        by_key[_key(name)] = country
    for alias, code in ALIASES.items():
        by_key[_key(alias)] = by_code[code]
    return by_key


_COUNTRY_BY_KEY = _catalog()


def country_from_filename(filename: str) -> Country | None:
    return _COUNTRY_BY_KEY.get(_key(Path(filename).stem))
