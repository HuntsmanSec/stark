# Code signing policy

S.T.A.R.K release files are built from the source code in this repository by GitHub Actions
(`.github/workflows/release.yml`) on GitHub-hosted runners. Nothing is built or signed on a
personal computer.

## Signatures on every release

| What | Signed with | How to check |
|---|---|---|
| Every release file (programs, pip packages, `SHA256SUMS.txt`) | Sigstore build provenance (GitHub artifact attestations) | `stark verify <file>` or `gh attestation verify <file> --repo HuntsmanSec/stark` |
| Windows program (`stark-windows-x64.exe`) | Authenticode, once Windows code signing is approved | File → Properties → Digital Signatures |
| macOS program (`stark-macos-arm64`) | Apple Developer ID and notarization, once enrolled | `codesign --verify --verbose stark-macos-arm64` |

`stark update` downloads a new version only if its SHA-256 matches `SHA256SUMS.txt` **and**
GitHub holds a signed build record for it from this repository's release workflow for that
release tag. Otherwise the download is discarded and nothing changes.

Windows: free code signing provided by [SignPath.io](https://signpath.io), certificate by
[SignPath Foundation](https://signpath.org) *(applied for, pending approval)*.

## Team roles

| Role | Members |
|---|---|
| Committers and reviewers | [HuntsmanSec](https://github.com/HuntsmanSec) |
| Approvers (each signing request is approved by hand) | [HuntsmanSec](https://github.com/HuntsmanSec) |

All team members use multi-factor authentication for GitHub and for the signing services.

## Privacy policy

This program will not transfer any information to other networked systems unless specifically
requested by the user or the person installing or operating it:

- **Indicator lookups** go only to the reputation sources the user connects (VirusTotal,
  AbuseIPDB, their own MISP server and so on). Each source receives the indicators being checked.
  Sources can be turned off at any time.
- **Update check:** the workspace asks GitHub's public releases API for the latest version
  number, at most every 12 hours. It sends no user data. Turn it off with
  `STARK_NO_UPDATE_CHECK=1`.
- **No telemetry.** S.T.A.R.K does not collect analytics or usage data. Logs pasted into the
  Log Arranger are processed in memory and never stored or sent anywhere.

The third-party services above have their own privacy policies.

## Uninstalling

- **Standalone program:** delete the file.
- **pip / pipx:** `pip uninstall stark-osint` or `pipx uninstall stark-osint`.
- **Your data** (accounts, API keys, cases) is kept outside the program so updates don't remove
  it. Run `stark paths` before uninstalling to see the folders, and delete them to remove all data.
