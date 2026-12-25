"""Make ``config/web_signals.json`` from a release archive of the OWASP Core Rule Set.

    uv run python scripts/build_web_signals.py data/raw/new_data/crs/f6d2825d.zip

Only single request rules with a pattern or a word list are taken: half of a chained rule matches
nearly everything. A rule that one of the hostile probes holds up for more than ``SLOW`` seconds is
left out and named in the file: Python's ``re`` can backtrack where the rule set's engine cannot.
So is a rule that matches one of the ``EVERYDAY`` texts: it says nothing. The project's ``OWN``
signs are added at the end and have to pass the same two tests.
"""

from __future__ import annotations

import random
import re
import sys
import time
import zipfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from warden.models.web_request import Place, SignalRule, SignalRules
from warden.paths import get_paths
from warden.web.signals import FAMILIES, TRANSFORMS
from warden.web.values import MAX_TEXT

SLOW = 0.05
EVERYDAY = (
    "a", "id", "name", "field0", "user_name", "firstName", "value1", "ordinary", "hello world",
    "red shoes", "12345", "3.14", "2024-01-02", "true", "bob@example.com", "/", "/index.html",
    "/shop/items", "/api/v1/users/42", "en-US",
)  # fmt: skip
_RULE = re.compile(r'SecRule\s+(\S+)\s+"((?:[^"\\]|\\.)*)"\s*(?:"((?:[^"\\]|\\.)*)")?')
_PLACES: dict[str, tuple[Place, ...]] = {
    "ARGS": ("argument", "name"),
    "ARGS_NAMES": ("name",),
    "XML": ("argument",),
    "FILES": ("argument",),
    "FILES_NAMES": ("argument",),
    "REQUEST_BODY": ("argument",),
    "REQUEST_FILENAME": ("path",),
    "REQUEST_BASENAME": ("path",),
    "REQUEST_URI": ("path",),
    "REQUEST_URI_RAW": ("path",),
    "REQUEST_LINE": ("path",),
    "REQUEST_COOKIES": ("cookie",),
    "REQUEST_HEADERS": ("header",),
}
_ORDER: tuple[Place, ...] = ("path", "name", "argument", "cookie", "header")


_VALUES: tuple[Place, ...] = ("name", "argument", "cookie", "header")
# Signs the rule set keeps in chains, in word lists or in checks that are not patterns.
OWN: tuple[tuple[str, tuple[Place, ...], str], ...] = (
    # An object for PHP's, Java's, .NET's or a YAML reader's unserialize.
    ("900100", _VALUES, r"(?:^|[;{:=\s\"'])[OC]:\+?\d{1,3}:\"[^\"\n]{1,120}\":\+?\d{1,4}:\{"),
    ("900110", _VALUES, r"\brO0AB[QXY]|\bAAEAAAD/{4}|!!(?:python/|java[x.]|ruby/)|!ruby/object"),
    # A sum inside a template mark, sent to see whether it is worked out.
    ("900120", ("path", *_VALUES),
     r"(?:[$#%@*]\{|\{\{|<%=?)\s{0,3}\(?\s{0,3}\d{1,10}\s{0,3}[-+*]\s{0,3}\d{1,10}"),
    # Inner addresses: written as one number, in hex or octal, or that of a cloud's own data.
    ("900130", ("path", *_VALUES),
     r"://(?:0x[0-9a-f]{1,8}(?:\.0x[0-9a-f]{1,3}){0,3}|0[0-7]{1,11}(?:\.[0-7]{1,4}){0,3}|\d{8,10})"
     r"(?::\d{1,5})?(?:[/?#]|$)|://(?:169\.254\.169\.254|metadata\.google\.internal|\[::)"),
    ("900140", ("argument",), r"^\s{0,5}[a-z]{2,8}://(?:localhost|127\.\d|0\.0\.0\.0)"),
    # A copy that an editor or a person left beside a page.
    ("900150", ("path",), r"[^/]\.(?:bak|backup|old|orig|save|sav|swp|swo|bkp|copy)$|\w~$"),
    # A token that says it needs no signature, and a way into every object of a script.
    ("900160", _VALUES, r"\"alg\"\s{0,5}:\s{0,5}\"none\""),
    ("900170", _VALUES, r"__proto__|constructor[\s\[.\"']{1,4}prototype"),
    # A line break followed by the name of a header.
    ("900180", ("path", *_VALUES),
     r"[\r\n]\s{0,3}(?:set-cookie|location|content-(?:type|length)|transfer-encoding)\s{0,3}:"),
)  # fmt: skip


def own_rules() -> list[SignalRule]:
    return [
        SignalRule(
            rule_id=rule_id,
            family=rule_id[:3],
            level=1,
            places=tuple(place for place in _ORDER if place in places),
            transforms=("urlDecodeUni",),
            pattern=pattern,
            ignore_case=rule_id != "900100" and rule_id != "900110",
        )
        for rule_id, places, pattern in OWN
    ]


def _pattern(text: str) -> str:
    def character(match: re.Match[str]) -> str:
        return f"\\U{int(match[1], 16):08x}"

    return re.sub(r"\\x\{([0-9a-fA-F]+)\}", character, text).replace("\\z", "\\Z")


def _words(archive: zipfile.ZipFile, root: str, operator: str, argument: str) -> str:
    if operator == "pm":
        words = argument.split()
    else:
        lines = [
            line.strip()
            for name in argument.split()
            for line in archive.read(f"{root}rules/{name}").decode("utf-8").splitlines()
        ]
        words = [line for line in lines if line and not line.startswith("#")]
    return "|".join(re.escape(word) for word in words)


def read_rules(path: Path) -> list[SignalRule]:
    found = []
    with zipfile.ZipFile(path) as archive:
        root = archive.namelist()[0].split("/")[0] + "/"
        for member in sorted(archive.namelist()):
            family = re.fullmatch(re.escape(root) + r"rules/REQUEST-(\d{3})-.*\.conf", member)
            if family is None or family[1] not in FAMILIES:
                continue
            in_chain = False
            for line in archive.read(member).decode("utf-8").replace("\\\n", "").splitlines():
                match = _RULE.match(line.strip())
                if match is None:
                    continue
                actions = match[3] or ""
                starts_chain = re.search(r"(?:^|[, ])chain(?:$|[, ])", actions) is not None
                part_of_chain, in_chain = in_chain or starts_chain, starts_chain
                rule_id = re.search(r"id:(\d{6})", actions)
                if part_of_chain or rule_id is None or not match[2].startswith("@"):
                    continue
                operator, _, argument = match[2][1:].partition(" ")
                if operator not in ("rx", "pm", "pmFromFile"):
                    continue
                places = {
                    place
                    for target in match[1].split("|")
                    for place in _PLACES.get(target.split(":")[0].lstrip("&"), ())
                    if not target.startswith("!")
                }
                if not places:
                    continue
                argument = argument.replace('\\"', '"')
                level = re.search(r"paranoia-level/(\d)", actions)
                found.append(
                    SignalRule(
                        rule_id=rule_id[1],
                        family=family[1],
                        level=int(level[1]) if level else 1,
                        places=tuple(place for place in _ORDER if place in places),
                        transforms=tuple(
                            name for name in re.findall(r"t:(\w+)", actions) if name in TRANSFORMS
                        ),
                        pattern=_pattern(argument)
                        if operator == "rx"
                        else _words(archive, root, operator, argument),
                        ignore_case=operator != "rx",
                    )
                )
    return found


def _probes() -> list[str]:
    rng = random.Random(1)  # noqa: S311
    one = list("a1 \t\n'\"()</\\.;|&=%${-*#_`~^+,[@!:?>}]")
    more = ["select ", "union ", "or ", "../", "/*", "--", "<a ", "on", "cat ", "if ", "x=", "&#",
            "\\x", "or 1", "and ", "' or ", "(select", "sh ", "echo ", "a ", "a=", "a.", "/bin/",
            "' ", '" ', "$(", "${a}", "0x", "=a&", "a,", "a/", "/a"]  # fmt: skip
    units = [*one, *more, *(a + b for a in one[:16] for b in one[2:24:2])]
    found = [unit * (MAX_TEXT // len(unit)) for unit in units]
    # A long run that nearly matches, then the character that makes it fail.
    found += [text[:-1] + end for text in found[: len(one) + len(more)] for end in ("\0", "!")]
    for pool in (one, more, one + more):
        found += ["".join(rng.choices(pool, k=MAX_TEXT))[:MAX_TEXT] for _ in range(15)]
    return found


def is_useless(rule: SignalRule) -> bool:
    pattern = re.compile(rule.pattern, re.IGNORECASE if rule.ignore_case else 0)
    if any(pattern.search(text) for text in EVERYDAY):
        return True
    for probe in _probes():
        started = time.perf_counter()
        pattern.search(probe)
        if time.perf_counter() - started > SLOW:
            return True
    return False


def main(archive: Path) -> None:
    rules = read_rules(archive) + own_rules()
    with ProcessPoolExecutor(3) as pool:
        useless = list(pool.map(is_useless, rules, chunksize=4))
    made = SignalRules(
        source=f"https://github.com/coreruleset/coreruleset commit {archive.stem}",
        license="Apache-2.0, Copyright (c) Trustwave and contributors, OWASP CRS project",
        left_out=tuple(rule.rule_id for rule, held in zip(rules, useless, strict=True) if held),
        rules=tuple(rule for rule, held in zip(rules, useless, strict=True) if not held),
    )
    path = get_paths().config / "web_signals.json"
    path.write_text(made.model_dump_json(indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(made.rules)} rules, left out: {', '.join(made.left_out)}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
