"""The Windows and server team on own logs (ARCHITECTURE §17.14)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel
from test_host_layer import training_events
from test_shadow import SECRET, _filled, _Model, _solved_cases

from warden.eval.shadow import ShadowError, learn_shadow, run_shadow
from warden.hosts import event_model
from warden.hosts.installed import model_dir
from warden.llm.router import ProviderError
from warden.models.host_reading import HostWords


class _HostModel(_Model):
    def __init__(self, word: str, *, down: bool = False) -> None:
        super().__init__()
        self.word, self.down = word, down

    def __call__(self, route: Any, messages: Any, schema: type[BaseModel]) -> tuple[str, int]:
        if schema is HostWords:
            self.asked.append(schema.__name__)
            if self.down:
                raise ProviderError(400, SECRET)
            words = {"actor": "person_or_script", "act": "looks_around", "verdict": self.word}
            return json.dumps(words), 1
        return super().__call__(route, messages, schema)


@pytest.fixture
def server_logs(tmp_path: Path) -> Path:
    folder = tmp_path / "server"
    folder.mkdir()
    lines = [
        f"Mar  4 05:00:{n:02d} web sshd[{n + 1}]: Failed password for u{n} from 8.8.4.4 port 1 ssh2"
        for n in range(20)
    ]
    lines += [
        "Mar  4 06:00:00 web sshd[90]: Accepted publickey for ann from 10.0.0.7 port 1 ssh2",
        "Mar  4 06:01:00 web sudo[91]:      ann : TTY=pts/0 ; PWD=/home/ann ; USER=root ; "
        f"COMMAND=/usr/bin/cat /etc/{SECRET}",
    ]
    (folder / "auth.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return folder


def _install() -> None:
    event_model.save(event_model.fit(training_events()), model_dir())


@pytest.mark.parametrize("word", ["attack", "benign"])
def test_sign_ins_are_counted_and_the_rest_is_read(
    tmp_data_dir: Path, server_logs: Path, word: str
) -> None:
    _solved_cases(tmp_data_dir)
    _install()
    model = _HostModel(word)
    report = run_shadow(server_logs, agents=True, invoke=model)
    counted = [g for g in report.guesses.values() if "sign-ins counted" in g.why]
    read = [g for g in report.guesses.values() if "reader:" in g.why]
    assert {g.guess for g in counted} >= {"attack"}
    assert read
    assert {g.guess for g in read} == {word}
    assert set(model.asked) == {"HostWords"}
    assert SECRET not in (report.run_dir / "guesses.csv").read_text(encoding="utf-8-sig")


def test_a_silent_model_gives_no_answer_never_benign(tmp_data_dir: Path, server_logs: Path) -> None:
    _solved_cases(tmp_data_dir)
    _install()
    report = run_shadow(server_logs, agents=True, invoke=_HostModel("benign", down=True))
    unread = [g for g in report.guesses.values() if "sign-ins counted" not in g.why]
    assert unread
    assert all(g.guess is None and "no answer" in g.why for g in unread)


def test_people_teach_the_team_but_not_about_guessing(
    tmp_data_dir: Path, tmp_path: Path, server_logs: Path
) -> None:
    _solved_cases(tmp_data_dir)
    _install()
    model = _HostModel("attack")
    for name in ("a.csv", "b.csv"):
        report = run_shadow(server_logs, agents=True, invoke=model)
        sheet = _filled(report.sheet_path, tmp_path / name, ["benign"] * len(report.sampled_ids))
        learn_shadow(report.run_id, sheet)
    model.asked.clear()
    last = run_shadow(server_logs, agents=True, invoke=model)
    assert model.asked == []
    assert any("people here answered" in g.why for g in last.guesses.values())
    guessing = [g for g in last.guesses.values() if "password guessing" in g.why]
    assert guessing
    assert all(g.guess == "attack" for g in guessing)


def test_a_changed_model_stops_the_run(tmp_data_dir: Path, server_logs: Path) -> None:
    _solved_cases(tmp_data_dir)
    _install()
    path = model_dir() / event_model.FILE
    path.write_bytes(path.read_bytes() + b"x")
    with pytest.raises(ShadowError, match="Windows and server layer"):
        run_shadow(server_logs, agents=True, invoke=_HostModel("attack"))
