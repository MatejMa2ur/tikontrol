# Releasing tikontrol

Versions follow [Semantic Versioning](https://semver.org/). Releases are tags `vX.Y.Z` on `master`. A tag starts two
workflows: `image.yml` publishes the image as `:X.Y.Z`, `:X.Y`, `:stable` and `:latest` (releases are never pruned;
commits on `master` get no image), labelled with `org.opencontainers.image.version`, and `release.yml` checks
the versions and makes a GitHub Release with the install files and `SHA256SUMS`.

Who follows what:

| Tag | Who uses it |
|---|---|
| `:stable` | New RouterOS App installs (`auto-update=yes`) and `selfhost.sh` / `compose.yaml`: every release, automatically on routers. |
| `:X.Y`, `:X.Y.Z` | Anyone who pins a version with `TIK_IMAGE`. |
| `:latest` | The newest release, like `:stable`. RouterOS installs from before v0.2.0 follow it, and RouterOS can't switch an app's image without deleting its data. |

## Steps

1. On a branch, move the `[Unreleased]` notes in `CHANGELOG.md` to a new `## [X.Y.Z] - <date>` section and update the
   links at the bottom. That section becomes the GitHub Release notes (`release.yml`). A **major release** (`0.Y.0`
   before 1.0, `X.0.0` after it; patch releases never) also gets:
   - a short `### Highlights` list (3–6 plain one-line items) at the top of its section, above the detailed notes;
   - an entry in `src/ui/src/lib/whatsnew.ts` with the same version and date, whose items match the highlights. The
     web UI shows it once as a "What's new" card after the upgrade, and from Settings → System → About.
     `tests/release.test.ts` fails when a major version has a changelog section but no card.
2. Set the version in `src/server/Cargo.toml` and `src/companion/Cargo.toml` (then `cargo check` in each to update its `Cargo.lock`) and in `src/ui` with
   `npm version X.Y.Z --no-git-tag-version`. The install links in `site/tikontrol.html` follow in step 3.
3. Point the install links at the new tag: replace the old `vX.Y.Z` in `README.md`, `docs/INSTALL.md`, `docs/DEPLOY.md`,
   `site/tikontrol.html` and the comments in `deploy/*.rsc` (`tests/release.test.ts` checks they all match `Cargo.toml`).
4. Before release: `npm audit` in `src/ui`, `cargo audit` in `src/server`, `node --test tests/*.test.ts`,
   `npm run check` and `npm run build`, `cargo test` and `cargo clippy --all-targets`, and a `/security-review`.
   Regenerate `THIRD_PARTY_LICENSES.txt` if dependencies changed.
5. Merge to `master`, then tag the merge commit and push the tag:
   ```sh
   git tag -a vX.Y.Z -m "tikontrol X.Y.Z" && git push origin vX.Y.Z
   ```
   Until the tag exists, the new install links and `:stable` don't resolve, so tag right after merging.
6. Check that both workflows passed, that the Release lists `SHA256SUMS`, and that `docker pull ghcr.io/matejma2ur/tikontrol:stable` works.

## Project website

`site/` is a static site (plain HTML and CSS, no scripts or outside requests). `.github/workflows/pages.yml` publishes
it to GitHub Pages on every push to `master` that changes `site/**`, or by hand from the Actions tab. **Once**, the
owner must enable Pages in the repository: Settings → Pages → Build and deployment → Source: **GitHub Actions**.
Screenshots in `site/img` use only the fictional `sample.json` data; check them before replacing any.

## Signing the macOS companion (optional)

Without these secrets the release still works and the macOS companion is unsigned. With them, `release.yml` signs it
with a Developer ID (hardened runtime), has Apple notarise it and staples the ticket, so Gatekeeper opens it without a
warning. macOS then shows the account's name (a person or a company) as the developer. That is only who built the
file: it doesn't make the project commercial or change the non-affiliation notice.

Add them under **Settings → Secrets and variables → Actions** in the repository, never in a file or a commit:

| Secret | What |
|---|---|
| `MACOS_CERT_P12` | A **Developer ID Application** certificate with its private key, exported from Keychain Access as `.p12`, then `base64 -i cert.p12 \| pbcopy`. |
| `MACOS_CERT_PASSWORD` | The password you gave the `.p12` export. |
| `NOTARY_KEY_P8` | An App Store Connect API key (Users and Access → Integrations → Team Keys, role Developer), the downloaded `.p8` as base64. |
| `NOTARY_KEY_ID` | That key's ID. |
| `NOTARY_ISSUER` | The Issuer ID shown above the key list. |

The secrets reach only the signing step, which runs only for a release tag. Revoke the API key and the certificate
in your Apple Developer account if one of them leaks. Check a signed download with
`spctl --assess --type execute --verbose=2 "tikontrol companion.app"` (it should say `source=Notarized Developer ID`).

## Signing the Windows companion (optional)

[SignPath Foundation](https://signpath.org) signs open-source projects for free. Its certificate names SignPath
Foundation as the publisher, and each signed file points to this project. tikontrol fits its rules as far as this
repository can show: an OSI licence (0BSD), public source, builds made only by GitHub Actions from that source,
and a [code signing policy](CODE_SIGNING.md). SignPath decides on the application; check their current terms
before applying.

1. Apply at signpath.org with this repository. Once accepted, SignPath creates the project and its signing policy.
2. In the repository, add the secret `SIGNPATH_API_TOKEN` (a SignPath CI user's token, under **Settings → Secrets and
   variables → Actions**) and the variables `SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_PROJECT_SLUG` and
   `SIGNPATH_SIGNING_POLICY_SLUG` (same page, **Variables**).
3. On the next release tag, `release.yml` uploads the unsigned `tikontrol-companion.exe`, SignPath asks the approver
   to confirm, and the signed file goes into the zip. The job waits up to an hour for that approval.

Without the token the Windows build stays unsigned, as before.

## Checking a download

```sh
curl -fsSLO https://github.com/MatejMa2ur/tikontrol/releases/download/vX.Y.Z/SHA256SUMS
curl -fsSLO https://raw.githubusercontent.com/MatejMa2ur/tikontrol/vX.Y.Z/deploy/selfhost.sh
sha256sum -c --ignore-missing SHA256SUMS
```
