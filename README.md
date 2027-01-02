# siglint

[![CI](https://github.com/a0merr/siglint/actions/workflows/ci.yml/badge.svg)](https://github.com/a0merr/siglint/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/siglint)](https://pypi.org/project/siglint/)
![Python](https://img.shields.io/badge/python-3.10+-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**Scan logs against Sigma-style detection rules and emit SARIF** — a small, dependency-light detection engine for the blue-team side of the house. Point it at an `auth.log`, write rules in YAML, get findings on the terminal or straight into GitHub's **Security** tab.

Built by a [Sigma](https://github.com/SigmaHQ/sigma) contributor — same detection-as-code idea, shrunk to a single CLI you can run in CI. It speaks real Sigma detection syntax: **3,136 of 3,161 SigmaHQ rules (99.2%) load and validate** — full `condition` expressions, wildcards, and the common modifiers.

## Demo (30 seconds)

![siglint demo: a Sigma rule with a filter, `siglint validate`, and a two-file scan that fails CI on high-severity findings](https://raw.githubusercontent.com/a0merr/siglint/main/assets/demo.gif)

```console
$ siglint scan examples/auth.log -r rules
6 finding(s) in examples/auth.log:

LEVEL  RULE                            COUNT  WHERE / LINE
----------------------------------------------------------------------------
CRIT   suspicious_download_pipe_shell      1  line 10
CRIT   uid0_account_created                1  line 9
HIGH   accepted_root_login                 1  line 7
HIGH   ssh_brute_force                     6  203.0.113.9  (within 10s)
MED    new_user_created                    1  line 9
MED    sudo_auth_failure                   1  line 8
```

## Install

```bash
pip install siglint
siglint scan /var/log/auth.log
```

It comes with 15 rules, so that works right away. Use `-r` for your own rules, or for a clone of [SigmaHQ](https://github.com/SigmaHQ/sigma).

## Usage

```bash
siglint scan <logfile>... [-r <rules-dir>] [options]

  -r, --rules PATH                  rule file or folder (default: ./rules, else the built-in rules)
  -f, --format {auto,syslog,json}   input format (default: auto)
  -o, --output {table,sarif,json}   report format (default: table)
  --sarif-file PATH                 also write SARIF to a file
  --fail-on {none,low,medium,high,critical}
                                    exit 1 when a finding reaches this level
```

Gate a pipeline on anything high or worse (thresholds count across every file):

```bash
siglint scan /var/log/auth.log /var/log/syslog -r rules --fail-on high --sarif-file results.sarif
```

Lint rules before shipping them — every error in one pass, plus duplicate ids:

```bash
$ siglint validate rules
15 rule(s) OK, 0 error(s).
```

## Writing a rule

Rules are Sigma YAML. Every key under `detection` except `condition`,
`threshold` and `timeframe` is a named **search**; `condition` combines them.

```yaml
title: Failed sudo Attempt
id: sudo_auth_failure
level: medium
logsource: auth
detection:
  selection:
    process|startswith: sudo
    message|contains: authentication failure
  filter_service_accounts:
    user: [jenkins, gitlab-runner, ansible]
  condition: selection and not filter_service_accounts
```

**Searches** — a map ANDs its fields; a list of maps ORs them; a list of plain
strings is a keyword search over the whole line.

**Conditions** — `and`, `or`, `not`, parentheses, and `1 of selection_*` /
`all of filter_*` / `1 of them`. A list of conditions is OR-ed.

**Values** — matching is case-insensitive (as in Sigma), `*` and `?` are
wildcards, a list means *any*, and `null` means the field is missing or empty.

| Modifier | Effect |
|----------|--------|
| `contains` / `startswith` / `endswith` | substring / prefix / suffix (default: whole value) |
| `all` | every listed value must match, not just one |
| `re` (`regex`) + `i` `m` `s` | Python regex, case-sensitive unless `\|i` |
| `windash` | `-flag` also matches `/flag` and unicode dashes |
| `cidr` | IP is inside a network, e.g. `10.0.0.0/8` |
| `gt` `gte` `lt` `lte` | numeric comparison |
| `cased` | exact-case string match |

**Thresholds and timeframes** — siglint's stand-in for Sigma's correlation
rules. Fire only after `count` matches per `group_by` value; add `timeframe`
and they must land inside a sliding window of that width:

```yaml
  threshold:
    count: 5
    group_by: src_ip
  timeframe: 1m        # 30s, 5m, 1h, 1d
```

Five failures in ten seconds fires; the same five spread across an afternoon
does not. Findings report the densest window and how long it spanned. Times are
read from syslog stamps, ISO-8601 JSON keys (`@timestamp`, `TimeCreated`, …),
PowerShell's `/Date(ms)/`, epoch numbers, and access-log brackets; year-less
syslog lines borrow the year of the file's first fully dated event and handle
a December → January rollover. Events with no readable time are left out of
windowed counts rather than guessed at.

The parser enriches each event with `src_ip` and `user` pulled from the
message, so rules can match those fields across syslog and JSON logs alike.
`raw` is the whole line, and `raw_decoded` is the same line with URL escapes
undone (`%20`, `%2f`, `+`): use it for web attacks.
Not supported (yet): `base64offset`, `fieldref`, pipe aggregations.

## How it works

```mermaid
flowchart LR
    LOG[log file] --> P[parsers<br/>syslog / JSON]
    P --> EV[enriched events]
    R[rules/*.yml] --> C[condition parser<br/>and / or / not / 1 of]
    C --> E[engine<br/>modifiers + threshold]
    EV --> E
    E --> F[findings<br/>sorted by severity]
    F --> T[table]
    F --> S[SARIF → GitHub Security]
```

- **parsers** — line → field dict; extracts `src_ip` / `user`
- **rules** — YAML loader + load-time validation (modifiers, regexes, references)
- **condition** — recursive-descent parser for Sigma condition expressions
- **engine** — wildcard/modifier matching and per-group threshold counting
- **sarif** — SARIF 2.1.0 so findings show up in the Security tab

## Rules included

| Rule | Level | What it catches |
|------|-------|-----------------|
| `reverse_shell_devtcp` | critical | bash reverse shell via `/dev/tcp` |
| `suspicious_download_pipe_shell` | critical | `curl … \| sh` dropper pattern |
| `uid0_account_created` | critical | second root-equivalent (UID 0) account |
| `log_tampering` | high | `history -c`, `unset HISTFILE`, log wiping |
| `ssh_brute_force` | high | 5+ failed SSH logins from one IP within 1m |
| `accepted_root_login` | high | successful interactive root login |
| `powershell_encoded_command` | high | base64 `-EncodedCommand` PowerShell |
| `web_sql_injection` | high | SQLi pattern in a web request, URL-encoded or not |
| `user_added_privileged_group` | high | account added to sudo/wheel/root |
| `windows_new_user` | high | Windows account created (Event ID 4720) |
| `sudo_auth_failure` | medium | failed sudo / privesc probing (CI accounts filtered) |
| `new_user_created` | medium | new account added with `useradd` (persistence) |
| `windows_new_service` | medium | Windows service installed (7045) |
| `web_path_traversal` | medium | `../../` directory traversal, URL-encoded or not |
| `windows_failed_logon` | medium | 3+ Windows failed logons (4625) within 5m |

Three sample logs ship in `examples/`: `auth.log` (syslog), `process_web.log`
(mixed syslog / web access / JSON), and `windows_events.json` (Windows event
JSON, as from `Get-WinEvent | ConvertTo-Json`).

See [CONTRIBUTING.md](https://github.com/a0merr/siglint/blob/main/CONTRIBUTING.md) to add your own rules.

## Accuracy

The built-in rules of 0.6.0, run on public logs.

**False alarms**, meaning alerts on events that were not attacks:

| Logs | Events | False alarms | What they were |
|---|---|---|---|
| [7 Windows machines](https://github.com/NextronSystems/evtx-baseline), normal software only | 6,611,239 | 270 (67 `high`) | 203 services installed, 57 encoded PowerShell commands from a setup tool, 10 accounts made by Windows |
| [Linux company network](https://doi.org/10.5281/zenodo.5789064), one of its eight testbeds | 147,272 | 20 | accounts made while the servers were set up |
| [Mac system log](https://github.com/logpai/loghub) | 117,283 | 0 | |
| Web servers: [NASA](https://ita.ee.lbl.gov/html/contrib/NASA-HTTP.html), [Elastic's sample](https://github.com/elastic/examples/tree/master/Common%20Data%20Formats/apache_logs) | 1,901,715 | 0 | |

**Attacks caught** in [HttpParamsDataset](https://github.com/Morzeux/HttpParamsDataset), written URL-encoded into an access log:

| Attack | Caught | |
|---|---|---|
| SQL injection | 6,768 of 10,852 (62%) | all generated by sqlmap, so expect less from attacks written by hand |
| Path traversal | 74 of 290 (26%) | plain `../../` only, not odd forms such as `..///` |

None of the 19,304 normal inputs in that set raised an alert.

**Not caught:** the Linux network's log also holds 7,703 lines of labeled attacks (site scanning, a
web shell, `sudo` abuse). No built-in rule covers those. For wider coverage, point `-r` at
[SigmaHQ](https://github.com/SigmaHQ/sigma)'s rules.

## GitHub Action

Scan logs in a workflow and get the findings in the repo's **Security** tab. Save
this as `.github/workflows/siglint.yml` and change the two log paths:

```yaml
name: siglint
on: [push, pull_request]

permissions:
  contents: read
  security-events: write # to report in the Security tab

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: a0merr/siglint@v0.6.0
        with:
          logs: |
            logs/auth.log
            logs/nginx/*.log
          fail-on: high
```

The logs can be files in the repo or come from an earlier step, such as
`docker logs app > app.log`.

| Input | Default | What it does |
|---|---|---|
| `logs` | required | log files, one per line; wildcards work |
| `rules` | `./rules`, else the built-in rules | your own rule file or folder |
| `fail-on` | `none` | fail the job at this level or above: `low`, `medium`, `high`, `critical` |
| `upload` | `true` | `false` skips the Security tab |

The `sarif` output is the path of the report, for a later step to use.

- **Private repos** need GitHub Code Security for the Security tab. Without it, set `upload: false`.
- **Each finding quotes the log line it matched**, so keep logs that hold secrets out of it.

## Develop

```bash
pip install -e ".[dev]"
pytest -q
```

## License

MIT — see [LICENSE](https://github.com/a0merr/siglint/blob/main/LICENSE).
