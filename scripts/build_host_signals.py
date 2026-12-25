"""Make ``config/host_signals.json`` from a release archive of the Sigma rules.

    uv run python scripts/build_host_signals.py data/raw/sigma/sigma-r2026-07-01.zip HARMLESS.jsonl

Only single-event Windows rules rated "high" or "critical" are taken. ``HARMLESS.jsonl`` holds the
ids of rules that matched an event of a harmless learning computer, one per line: they are left out
and named in the file. So are rules with a regular expression, which an attacker's text could slow
down, and rules the SQLite backend cannot compile.
"""

from __future__ import annotations

import re
import sys
import zipfile
from concurrent.futures import ProcessPoolExecutor
from itertools import batched
from pathlib import Path

from sigma.collection import SigmaCollection

from warden.detection.sigma_runner import compile_rule
from warden.models.host_signals import ExpertRule, ExpertRules
from warden.paths import get_paths

_MEMBER = re.compile(r"^[^/]+/rules(-threat-hunting)?/windows/.*\.yml$")
_LEVELS = ("high", "critical")


def _compiled(texts: tuple[str, ...]) -> list[ExpertRule]:
    found = []
    for text in texts:
        try:
            for rule in SigmaCollection.from_yaml(text).rules:
                level = str(rule.level.name).lower() if rule.level else ""
                if level not in _LEVELS:
                    continue
                done = compile_rule(rule)
                if "REGEXP" in done.where.upper():
                    continue
                tags = (str(tag) for tag in rule.tags)
                found.append(
                    ExpertRule(
                        rule_id=done.rule_id,
                        title=rule.title,
                        author=rule.author or "",
                        level=level,
                        tactics=tuple(
                            sorted(
                                t.removeprefix("attack.")
                                for t in tags
                                if re.fullmatch(r"attack\.[a-su-z][a-z\-]+|attack\.t[a-z\-]+", t)
                            )
                        ),
                        fields=tuple(sorted(done.fields)),
                        where=done.where,
                    )
                )
        except Exception as exc:  # one unusable rule must not stop the build
            print(f"left out: {type(exc).__name__}", file=sys.stderr)
    return found


def main(archive: Path, harmless: Path) -> None:
    out = frozenset(harmless.read_text("utf-8").split())
    with zipfile.ZipFile(archive) as source:
        texts = [source.read(m).decode("utf-8") for m in source.namelist() if _MEMBER.match(m)]
    with ProcessPoolExecutor(4) as pool:
        rules = [rule for part in pool.map(_compiled, batched(texts, 60)) for rule in part]
    rules.sort(key=lambda rule: rule.rule_id)
    result = ExpertRules(
        source="https://github.com/SigmaHQ/sigma",
        licence="Detection Rule License 1.1",
        version=archive.stem,
        left_out=tuple(sorted(r.rule_id for r in rules if r.rule_id in out)),
        rules=tuple(r for r in rules if r.rule_id not in out),
    )
    path = get_paths().config / "host_signals.json"
    path.write_text(result.model_dump_json(indent=1) + "\n", encoding="utf-8", newline="\n")
    print(len(result.rules), "rules,", len(result.left_out), "left out")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
