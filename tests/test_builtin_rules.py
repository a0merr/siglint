"""Without -r: ./rules when it's there, otherwise the rules that ship with siglint."""
from pathlib import Path

import pytest

from siglint.cli import main
from siglint.engine import run_rules
from siglint.parsers import parse_line
from siglint.rules import load_rules

LOG = str(Path(__file__).resolve().parent.parent / "examples" / "auth.log")
RULE = """title: Only mine
id: only_mine
level: low
detection:
  keywords: ['sshd']
  condition: keywords
"""


def test_scan_uses_the_built_in_rules_in_an_empty_folder(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["scan", LOG, "--fail-on", "high"]) == 1
    out, err = capsys.readouterr()
    assert "ssh_brute_force" in out and "built-in rules" in err


def test_a_local_rules_folder_still_wins(tmp_path, monkeypatch, capsys):
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "mine.yml").write_text(RULE)
    monkeypatch.chdir(tmp_path)
    assert main(["scan", LOG]) == 0
    out, err = capsys.readouterr()
    assert "only_mine" in out and "ssh_brute_force" not in out and err == ""


def test_validate_checks_the_built_in_rules(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["validate"]) == 0
    assert "15 rule(s) OK" in capsys.readouterr().out


def test_an_explicit_missing_folder_is_still_an_error(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["scan", LOG, "-r", "nope"]) == 2


@pytest.mark.parametrize("line, expected", [
    ('"GET /p?id=1%27%20UNION%20SELECT%20pass HTTP/1.1" 200', {"web_sql_injection"}),
    ('"GET /p?id=1+union+all+select+1,2 HTTP/1.1" 200', {"web_sql_injection"}),
    ('"GET /p?id=1%27%20and%205571%3D5571-- HTTP/1.1" 200', {"web_sql_injection"}),
    ('"GET /p?id=1%27%20or%20%271%27=%271 HTTP/1.1" 200', {"web_sql_injection"}),
    ('"GET /p?id=1;select+pg_sleep(5) HTTP/1.1" 200', {"web_sql_injection"}),
    ('"GET /size?width=5&and=3%3D4 HTTP/1.1" 200', set()),
    ('{"Id": 4104, "Message": "[Threading.Thread]::Sleep(500); Start-Sleep (5); time.sleep(1)"}', set()),
    ('"GET /p?f=..%2f..%2Fetc/passwd HTTP/1.1" 200', {"web_path_traversal"}),
    ('"GET /reunion?q=100%25+select+committee HTTP/1.1" 200', set()),
    ("Jan 20 11:13:12 web01 useradd[493]: new user: name=ait, UID=1001, GID=1001", {"new_user_created"}),
    ('{"Id": 62443, "Message": "First logon of new user"}', set()),
])
def test_what_the_rules_match(line, expected):
    rules = load_rules(str(Path(__file__).resolve().parent.parent / "rules"))
    assert {f.rule.id for f in run_rules(rules, [parse_line(line)])} == expected


def test_a_normal_install_does_not_fail_a_build_on_high(tmp_path):
    log = tmp_path / "system.json"
    log.write_text('{"Id": 7045, "Message": "ServiceName: Mozilla Maintenance Service"}')
    assert main(["scan", str(log), "--fail-on", "high"]) == 0
    assert main(["scan", str(log), "--fail-on", "medium"]) == 1
