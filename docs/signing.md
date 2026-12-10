# Release signing (maintainers)

Three layers, in the order they were set up. The release workflow already contains all three;
Windows and macOS signing switch on by themselves once their secrets exist, and stay off
(the build still succeeds, unsigned) until then.

## 1. Sigstore build provenance (on, free)

`actions/attest-build-provenance` signs every release file in the `release` job, after any
Windows or macOS signing, so the record covers the files people actually download. GitHub stores
the record, and the release gets `stark-provenance.sigstore.json` for offline checks.

Checking a file:

```bash
stark verify stark-windows-x64.exe                       # GitHub's record (+ full Sigstore check if gh is signed in)
gh attestation verify stark-windows-x64.exe --repo HuntsmanSec/stark
gh attestation verify stark-windows-x64.exe --repo HuntsmanSec/stark --bundle stark-provenance.sigstore.json
```

`stark update` refuses a download without a matching record for the release tag. Releases before
v0.5.1 have no record.

Nothing to configure. It needs the `id-token: write` and `attestations: write` permissions the
`release` job already has.

## 2. Windows: SignPath Foundation (free for open source, needs approval)

### Before applying

SignPath Foundation's [conditions](https://signpath.org/terms) that apply to S.T.A.R.K:

- [x] OSI licence (MIT), no proprietary components, released, functionality documented on the
      download page
- [x] Built from source on GitHub-hosted runners by a workflow in this repository
- [x] [Code signing policy](code-signing-policy.md) with the required wording, team roles,
      privacy policy and uninstall steps, linked as "Code signing policy" from the README, the
      website and every release
- [x] Product name and version embedded in the Windows program (`scripts/win_version_info.py`)
- [ ] **Multi-factor authentication** on the HuntsmanSec GitHub account (and later SignPath)
- [ ] **Reputation**: SignPath asks for a verifiable reputation before signing downloadable
      programs. Stars, users, mentions and a release history help.
- [ ] **"No hacking tools"**: they don't sign software that identifies exploitable
      vulnerabilities. S.T.A.R.K detects breaches and checks reputation, which they allow, but the
      optional Shodan source lists known CVEs for an IP. Explain this in the application (it is
      passive, third-party data about indicators already seen in an incident), or be ready to
      drop the CVE count from Shodan results if they ask.

### Apply

1. Apply at <https://signpath.org/apply> with the repository URL, the website
   (<https://huntsmansec.github.io/stark/>) and the policy page. Approval takes weeks.
2. Once approved, SignPath sets up an organisation and a project. In the project:
   - connect the GitHub repository as a **Trusted Build System** (GitHub.com)
   - create an artifact configuration for a single PE file (`stark-windows-x64.exe`) with
     product name `S.T.A.R.K` and the product version enforced
   - create a signing policy, e.g. `release-signing`, with manual approval by HuntsmanSec
3. Add to the repository (*Settings → Secrets and variables → Actions*):

| Kind | Name | Value |
|---|---|---|
| Secret | `SIGNPATH_API_TOKEN` | API token of a SignPath CI user that may submit to the policy |
| Variable | `SIGNPATH_ORGANIZATION_ID` | SignPath organisation ID |
| Variable | `SIGNPATH_PROJECT_SLUG` | project slug (default `stark`) |
| Variable | `SIGNPATH_SIGNING_POLICY` | signing policy slug (default `release-signing`) |

The next tag then submits the Windows build to SignPath, waits for your approval in SignPath,
checks the Authenticode signature, and continues the release with the signed file.

**Alternatives if SignPath declines:** Microsoft Trusted Signing (Azure, about $10/month, check
eligibility) or an OV certificate with cloud signing (SSL.com eSigner, DigiCert KeyLocker). Both
need a different signing step in place of the SignPath ones.

## 3. macOS: Apple Developer ID and notarization (about $99/year)

1. Enrol in the [Apple Developer Program](https://developer.apple.com/programs/enroll/)
   (individual, or organisation with a D-U-N-S number so the company name shows).
2. In Xcode or the developer portal, create a **Developer ID Application** certificate and
   export it with its private key as a `.p12` with a password.
3. Create an app-specific password at <https://account.apple.com> (*Sign-In and Security →
   App-Specific Passwords*) for notarization.
4. Add these repository secrets:

| Secret | Value |
|---|---|
| `MACOS_CERTIFICATE_P12` | the `.p12` file, base64-encoded: `base64 -i cert.p12 \| pbcopy` |
| `MACOS_CERTIFICATE_PASSWORD` | the `.p12` password |
| `MACOS_SIGN_IDENTITY` | e.g. `Developer ID Application: Your Name (TEAMID1234)` |
| `APPLE_ID` | the Apple ID email |
| `APPLE_TEAM_ID` | the 10-character team ID |
| `APPLE_APP_PASSWORD` | the app-specific password |

The next tag then signs the macOS program with the hardened runtime
(`packaging/macos/entitlements.plist`), checks the signature and notarizes it with Apple.
A bare command-line program can't have the notarization ticket stapled to it, so Gatekeeper
confirms it online the first time it runs.

The entitlements are the usual ones a PyInstaller one-file program needs. This path hasn't run
yet because there is no certificate, so check the first signed release on a Mac before
announcing it:

```bash
codesign --verify --strict --verbose=2 stark-macos-arm64
spctl --assess --type execute --verbose stark-macos-arm64    # expect: accepted, source=Notarized Developer ID
./stark-macos-arm64 --version
```

If the program fails to start, the build log of the *Notarize (macOS)* step and
`xcrun notarytool log <submission-id>` say why. Removing the secrets turns signing off again.
