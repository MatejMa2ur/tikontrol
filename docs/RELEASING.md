# Releasing tikontrol

Versions follow [Semantic Versioning](https://semver.org/). Releases are tags `vX.Y.Z` on `master`. A tag starts two
workflows: `image.yml` publishes the image as `:X.Y.Z`, `:X.Y` and `:stable` (never pruned), and `release.yml` checks
the versions and makes a GitHub Release with the install files and `SHA256SUMS`.

Who follows what:

| Tag | Who uses it |
|---|---|
| `:stable` | New RouterOS App installs (`auto-update=yes`) and `selfhost.sh` / `compose.yaml`: every release, automatically on routers. |
| `:X.Y`, `:X.Y.Z` | Anyone who pins a version with `TIK_IMAGE`. |
| `:latest` | Every commit on `master`, for testing. RouterOS installs from before v0.1.0 still follow it. |

## Steps

1. On a branch, move the `[Unreleased]` notes in `CHANGELOG.md` to a new `## [X.Y.Z] - <date>` section and update the
   links at the bottom.
2. Set the version in `src/server/Cargo.toml` and `src/companion/Cargo.toml` (then `cargo check` in each to update its `Cargo.lock`) and in `src/ui` with
   `npm version X.Y.Z --no-git-tag-version`.
3. Point the install links at the new tag: replace the old `vX.Y.Z` in `README.md`, `docs/INSTALL.md`, `docs/DEPLOY.md`
   and the comments in `deploy/*.rsc` (`tests/release.test.ts` checks they all match `Cargo.toml`).
4. Before release: `npm audit` in `src/ui`, `cargo audit` in `src/server`, `node --test tests/*.test.ts`,
   `npm run check` and `npm run build`, `cargo test` and `cargo clippy --all-targets`, and a `/security-review`.
   Regenerate `THIRD_PARTY_LICENSES.txt` if dependencies changed.
5. Merge to `master`, then tag the merge commit and push the tag:
   ```sh
   git tag -a vX.Y.Z -m "tikontrol X.Y.Z" && git push origin vX.Y.Z
   ```
   Until the tag exists, the new install links and `:stable` don't resolve, so tag right after merging.
6. Check that both workflows passed, that the Release lists `SHA256SUMS`, and that `docker pull ghcr.io/matejma2ur/tikontrol:stable` works.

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

Windows signing needs a separate code-signing certificate; the Windows build stays unsigned for now.

## Checking a download

```sh
curl -fsSLO https://github.com/MatejMa2ur/tikontrol/releases/download/vX.Y.Z/SHA256SUMS
curl -fsSLO https://raw.githubusercontent.com/MatejMa2ur/tikontrol/vX.Y.Z/deploy/selfhost.sh
sha256sum -c --ignore-missing SHA256SUMS
```
