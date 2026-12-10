<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
  <img src="docs/assets/logo.svg" alt="S.T.A.R.K: Security Threat Assessment and Reputation Kit" width="440">
</picture>

A case workspace and command-line toolkit for OSINT / threat-intelligence reputation lookups.
Arrange messy SIEM, EDR, firewall and WAF logs, check indicators against 20 reputation sources (including your own MISP),
map MITRE ATT&CK and generate the incident report. Includes STIX 2.1 and DFIR integrations.

[![CI](https://github.com/HuntsmanSec/stark/actions/workflows/ci.yml/badge.svg)](https://github.com/HuntsmanSec/stark/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/HuntsmanSec/stark?sort=semver)](https://github.com/HuntsmanSec/stark/releases)
![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-blue)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

</div>

---

## S.T.A.R.K Workspace (no command line needed)

Download the binary for your OS from the [latest release](https://github.com/HuntsmanSec/stark/releases/latest)
and double-click it (or run `stark` after installing with pip). Your browser opens the workspace.

- **Accounts and team workspaces**: everyone gets a personal workspace. Create a team, share the
  invite code, and teammates see each other's case changes live.
- **Cases (triage)**: severity, status, TLP, assignee, notes, team discussion and an activity log,
  alert details (alert name, customer, Finding ID, alert link) and ticket fields, with a four-step
  guide: *Arrange logs → Check indicators → Review ATT&CK → Write report*.
- **Log Arranger**: drop in exports from Microsoft Sentinel, Defender, Splunk, Elastic, QRadar,
  LogRhythm, CrowdStrike, SentinelOne, Palo Alto, Fortinet, Cisco ASA, AWS/Azure/Cloudflare WAF,
  Zeek, Suricata, Windows event XML or any syslog/CEF/CSV/JSON. You get one clean UTC timeline
  with extracted indicators, hosts, accounts and processes.
  **Logs are never stored:** they're processed in memory, live only in your browser tab, and
  auto-purge after 30 minutes.
- **Security finding analysis**: flags authentication anomalies (brute force, spraying, MFA
  fatigue, impossible travel, unusual devices), PowerShell/LOLBin abuse (encoded commands are
  decoded), malware traces, and network/C2 activity including beaconing and **typosquatted
  domains**. Every finding explains why it fired, how confident it is and what to do.
- **Investigate**: pivot on any host, user or IP, see related activity around an event, and look up
  assets by IP, hostname or MAC in the logs and your asset inventory.
- **Paste any IOC** (fanged or defanged) in the top bar for a quick reputation summary and the
  cases it already appears in.
- **Observables**: one-click reputation checks across every configured source. Sources that error
  or have no data are left out, so they never clutter an investigation.
- **Automatic MITRE ATT&CK mapping**: techniques are mapped from the evidence (findings, arranged
  logs, threat intelligence on the indicators, events, artifacts and the alert name), each with
  what supports it. Remove what doesn't fit; it stays removed.
- **SOC report writer**: correlates the logs, OSINT enrichment, past tickets, past closures and
  client pentest notes, reaches a verdict and writes exactly one outcome: **append** to an open
  ticket with the same entities, **close as non-threatening** (pentest to ignore, already
  remediated, benign or misfire), or **raise an incident** (analyst-only assessment plus a customer
  report). Unannounced pentests never reach the customer. A detailed technical report is also
  available. Indicators are Markdown `code` and **always defanged** on the final dot
  (`hxxps://bad.example[.]com`, `185.220.101[.]1`), while the alert link stays live.
- **Guided setup**: right after sign-up, connect your API keys (with a one-click key test) before
  opening the first case.
- **Exports**: report, STIX 2.1, MISP event (or send straight to MISP), CSV, IRFlow Timeline IOC list, VESTIGEX sweep list, hash set.

See [docs/workspace.md](docs/workspace.md) for team hosting, privacy details and the full list
of supported log formats.

## Features

<p align="center"><img src="docs/assets/stark-infographic.svg" alt="S.T.A.R.K features and limitations" width="820"></p>

- **20 reputation sources** in one query: VirusTotal, AbuseIPDB, urlscan.io, ANY.RUN, Joe Sandbox,
  Hybrid Analysis, Recorded Future, Cisco Talos, AlienVault OTX, MalwareBazaar, ThreatFox, URLhaus,
  Have I Been Pwned, MXToolbox, Shodan, GreyNoise, Pulsedive, IPinfo, crt.sh and your own **MISP**
- **MISP in both directions**: look indicators up in your MISP server, and send a finished case
  back as an event (TLP, ATT&CK techniques and IDS flags included)
- **Single or bulk lookups**: arguments, files, stdin pipes or STIX bundles. Defanged input
  (`hxxps://evil[.]com`) is refanged automatically
- **One consolidated verdict** per observable (`malicious`, `suspicious`, `harmless`, `unknown`)
  with per-source detail, scores, malware families and pivot links
- **STIX 2.1**: export indicators, observables, malware families, relationships and notes with
  TLP 2.0 markings. Import observables from any STIX 2.x bundle
- **DFIR integrations**: enrich Hayabusa timelines, feed IRFlow Timeline IOC Matching, build
  VESTIGEX IOC sweep lists and hash sets
- **Your keys, your control**: keys come from a local config file or environment variables and
  are never logged. Sources without a key are skipped
- **Fast and polite**: concurrent lookups, per-source rate limits tuned for free tiers, and a local
  SQLite cache so repeat lookups don't use up your quota
- **Cross-platform**: pure Python with a single runtime dependency (`requests`). Standalone
  binaries for Windows, macOS and Linux are attached to each release
- **Automation-friendly**: table, JSON, JSONL, CSV, Markdown and STIX output, plus
  `--fail-on malicious` exit codes for CI and SOAR pipelines

## Install

**pip / pipx** (recommended, works on every OS):

```bash
pipx install git+https://github.com/HuntsmanSec/stark.git
```

**From source:**

```bash
git clone https://github.com/HuntsmanSec/stark.git
cd stark
python -m pip install .
```

**Standalone binary:** download `stark-<os>` from the
[latest release](https://github.com/HuntsmanSec/stark/releases/latest). No Python needed.

Every release file is signed with Sigstore by this repository's release workflow. Check a
download with `stark verify stark-windows-x64.exe` (any installed S.T.A.R.K works) or
`gh attestation verify stark-windows-x64.exe --repo HuntsmanSec/stark`. `stark update` runs
this check automatically. See the [code signing policy](docs/code-signing-policy.md).

**Docker:**

```bash
docker build -t stark .
docker run -d -p 8765:8765 -v stark-data:/data stark          # workspace; data kept in the stark-data volume
docker run --rm -v stark-data:/data stark query 8.8.8.8        # CLI using the same keys
```

## Updating (your data is kept)

Updating replaces the program only. Your accounts, workspaces, **API keys**, **cases**, pentest
notes, assets and settings are stored outside it, in your user data and config folders (run
`stark paths` to see them), so they carry over to every new version. Before a new version changes
the workspace database, a copy is saved to `<data folder>/backups` automatically (the last 10 are
kept), so you can always go back.

| Installed with | Update |
|---|---|
| Standalone binary | `stark update` downloads the new binary, verifies its SHA-256 checksum and replaces the old one. Or download the new file from the [releases page](https://github.com/HuntsmanSec/stark/releases/latest) and replace the old file |
| pip | `stark update`, or `python -m pip install --upgrade git+https://github.com/HuntsmanSec/stark.git@vX.Y.Z` |
| pipx | `stark update`, or `pipx install --force git+https://github.com/HuntsmanSec/stark.git@vX.Y.Z` |
| Git checkout | `git pull` then `python -m pip install -e .` |
| Docker | rebuild or pull the image and recreate the container with the **same** volume (`-v stark-data:/data`) |

Then restart the workspace. `stark update --check` only reports whether a new release exists. The
workspace also shows a notice in the sidebar when one is available (it asks the public GitHub
releases API and sends no data; turn this off with `STARK_NO_UPDATE_CHECK=1`).

**Backups and moving to another computer**

```bash
stark backup -o stark-backup.zip     # workspace database (accounts, API keys, cases) + CLI config
stark backup --list                  # automatic backups made before upgrades
stark restore stark-backup.zip       # stop the workspace first; current data is saved before restoring
```

The backup holds your API keys and case data, so keep it private.

## Configure API keys

You set every API key yourself. STARK never ships with keys. In the workspace, use the
**API keys & settings** page. On the command line:

```bash
stark config init                 # interactive, input hidden
stark config set virustotal       # prompt for one key (keeps it out of shell history)
stark config show                 # masked view of what is configured
stark providers                   # which sources are ready / need a key
```

Or use environment variables (these take precedence over the file):

```bash
export STARK_VIRUSTOTAL_API_KEY=...
export STARK_ABUSECH_API_KEY=...      # one abuse.ch Auth-Key covers MalwareBazaar, ThreatFox, URLhaus
```

```powershell
# Windows PowerShell
$env:STARK_VIRUSTOTAL_API_KEY = "..."
```

| Config key | Sources | Get a key |
|---|---|---|
| `virustotal` | VirusTotal | https://www.virustotal.com/gui/my-apikey |
| `abuseipdb` | AbuseIPDB | https://www.abuseipdb.com/account/api |
| `urlscan` | urlscan.io | https://urlscan.io/user/profile/ |
| `anyrun` | ANY.RUN TI Lookup | https://app.any.run/profile |
| `joesandbox` | Joe Sandbox | https://jbxcloud.joesecurity.org/user |
| `hybridanalysis` | Hybrid Analysis | https://www.hybrid-analysis.com/my-account?tab=%23api-key-tab |
| `recordedfuture` | Recorded Future | Your Recorded Future account team |
| `otx` | AlienVault OTX (optional) | https://otx.alienvault.com/api |
| `abusech` | MalwareBazaar, ThreatFox, URLhaus | https://auth.abuse.ch/ |
| `hibp` | Have I Been Pwned | https://haveibeenpwned.com/API/Key |
| `mxtoolbox` | MXToolbox | https://mxtoolbox.com/User/Api/ |
| `shodan` | Shodan | https://account.shodan.io |
| `greynoise` | GreyNoise (optional) | https://viz.greynoise.io/account/api-key |
| `pulsedive` | Pulsedive (optional) | https://pulsedive.com/account |
| `ipinfo` | IPinfo (optional) | https://ipinfo.io/account/token |
| `misp` + `misp_url` | MISP (your server) | MISP: *My profile → Auth keys*; `misp_url` is the server address |
| - | Cisco Talos, crt.sh | No key needed |

The config file is `%APPDATA%\stark\config.toml` on Windows and `~/.config/stark/config.toml`
on macOS/Linux. It is created with `0600` permissions. See
[`examples/config.example.toml`](examples/config.example.toml) and
[docs/providers.md](docs/providers.md).

## Command-line usage

### Single observable

```text
$ stark query 185.220.101.1          # keyless sources only; add keys for VirusTotal, AbuseIPDB, ...
185.220.101.1  [ipv4]  ->  MALICIOUS  (1 malicious, 2 suspicious, 0 harmless, 4 sources)
  families: CryptoMining, SSH Brute Force, Tor Proxy
Source    | Verdict    | Score | Details
----------+------------+-------+------------------------------------------------------------------
talos     | UNKNOWN    |       | No public API - open the Reputation Center link  <https://talosintelligence.com/...>
otx       | SUSPICIOUS | 70    | 50 pulse(s): Webscanners ...  <https://otx.alienvault.com/indicator/ip/185.220.101.1>
greynoise | SUSPICIOUS |       | unknown, last seen 2026-11-20  <https://viz.greynoise.io/ip/185.220.101.1>
pulsedive | MALICIOUS  | 100   | risk critical, threats: CryptoMining, SSH Brute Force, Tor Proxy  <https://pulsedive.com/...>
```

### Multiple observables

```bash
stark query 8.8.8.8 evil[.]com hxxps://bad.example/payload 44d88612fea8a8f36de82e1278abb02f user@corp.com
stark query -f iocs.txt                       # one per line, '#' comments allowed
cat iocs.txt | stark query                    # stdin
stark query -f iocs.txt -F csv -o results.csv
stark query -f iocs.txt --types ip,hash       # only some types
stark query 1.2.3.4 -p vt,abuseipdb,greynoise # only some sources
stark query 1.2.3.4 -x shodan                 # skip a source
stark query example.com --all                 # include informational sources (IPinfo, crt.sh)
```

### Output formats

`-F/--format`: `table` (default), `json`, `jsonl`, `csv`, `md`, `stix`, `misp`, `irflow`, `vestigex`, `hashset`.

```bash
stark query -f iocs.txt -F json --raw -o results.json   # include raw source details
stark query -f iocs.txt -F md -o report.md              # Markdown report (defanged)
stark query -f iocs.txt --stix bundle.json              # any format + a STIX bundle
stark query -f iocs.txt --fail-on malicious -q -F jsonl # exit code 3 if anything is malicious
```

### STIX 2.1

```bash
stark query -f iocs.txt -F stix --tlp amber -o stark.stix.json   # export
stark query --stix-in threat-feed.stix.json                       # import observables from a bundle
stark query --stix-in feed.json -F stix --stix-all -o enriched.json
```

See [docs/stix.md](docs/stix.md) for the object model.

### Extract IOCs without querying

```bash
stark extract report.pdf.txt phishing.eml --defang
stark extract timeline.csv -F csv
```

Private/reserved IPs, well-known Microsoft/CDN noise domains and file names that look like domains
(`invoice.exe`, `Security.evtx`) are filtered out. Use `--include-private` to keep RFC1918 addresses.

## DFIR integrations

| Tool | How STARK integrates |
|---|---|
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | `stark enrich timeline.csv --preset hayabusa` mines `Details`/`ExtraFieldInfo` (CSV or JSON/JSONL), skips `IMPHASH`, and writes the timeline back with `STARK_Verdict`, `STARK_Score`, `STARK_FlaggedBy`, `STARK_Families` and `STARK_IOCs` columns |
| [IRFlow Timeline](https://github.com/r3nzsec/irflow-timeline) | `-F irflow` writes an IOC list with the `ioc_value` header that IRFlow's *IOC Matching* loader reads, plus verdict columns. `stark enrich export.csv --preset irflow` enriches IRFlow CSV/TSV exports |
| [MISP](https://www.misp-project.org) | Lookup source (`misp` + `misp_url`), `-F misp` event JSON, and *Send to MISP* from a workspace case |
| [VESTIGEX](https://vestigex.app) | `-F vestigex` writes an IOC sweep list, `-F hashset` a known-bad hash set, `-F stix` a STIX bundle. `--preset vestigex` enriches VESTIGEX CSV exports |

```bash
# Hayabusa -> STARK -> IRFlow
hayabusa csv-timeline -d ./evtx -p verbose -o timeline.csv
stark enrich timeline.csv --preset hayabusa --only-flagged \
      --enriched timeline.flagged.csv -F irflow -o irflow-iocs.csv --stix iocs.stix.json
# open timeline.flagged.csv in IRFlow, or load irflow-iocs.csv in Actions -> IOC Matching
```

Details and workflows: [docs/integrations.md](docs/integrations.md).

## Library use

```python
from stark import Stark

stark = Stark(providers=["virustotal", "abuseipdb"])
for report in stark.query_many(["185.220.101.1", "evil.example"]):
    print(report.observable.value, report.verdict.value, report.flagged_by)
```

## How verdicts are consolidated

Each source result is normalised to `malicious`, `suspicious`, `harmless`, `unknown` or `error`,
plus an optional 0-100 score. The consolidated verdict is the **worst** answer from any source that
answered. Errors (bad key, quota, timeout) never count as a verdict. Per-source thresholds are
documented in [docs/providers.md](docs/providers.md). Always confirm a verdict before acting on it.

## OPSEC

STARK only does **passive lookups**. It never submits files or URLs for scanning, so nothing you
look up gets published to public scan feeds. Your queries still reach every source you enable, so
disable the ones you don't want with `stark config disable <provider>` or `-x`.

## Code signing policy

Release files are built and signed only by GitHub Actions from this repository. Details, team
roles and the privacy policy: [docs/code-signing-policy.md](docs/code-signing-policy.md).
Maintainer setup for Windows and macOS signing: [docs/signing.md](docs/signing.md).

## Versioning

STARK follows [Semantic Versioning 2.0.0](https://semver.org). Releases are tagged `vMAJOR.MINOR.PATCH`
and listed in [CHANGELOG.md](CHANGELOG.md).

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), including how to add a
new source in about 40 lines. Source ideas come from
[awesome-osint](https://github.com/jivoi/awesome-osint).

## License

[MIT](LICENSE) © HuntsmanSec. Third-party services are subject to their own terms of use and API
limits. You are responsible for complying with them.
