"""Without -r: ./rules when it's there, otherwise the rules that ship with siglint."""
from pathlib import Path

from siglint.cli import main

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
