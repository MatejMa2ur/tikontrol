// The install links in the docs and scripts point at the release tag of the current version (docs/RELEASING.md), and the
// versions agree, so a release never sends people to another version's installer.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readFileSync, readdirSync } from 'node:fs'
import { releases } from '../src/ui/src/lib/whatsnew.ts'

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8')
const version = /^version = "(.+)"/m.exec(read('src/server/Cargo.toml'))![1]

test('Cargo.toml files, package.json and the changelog agree', () => {
  assert.equal(JSON.parse(read('src/ui/package.json')).version, version)
  assert.equal(/^version = "(.+)"/m.exec(read('src/companion/Cargo.toml'))![1], version, 'the desktop companion ships with each release')
  assert.match(read('CHANGELOG.md'), new RegExp(`^## \\[${version.replaceAll('.', '\\.')}\\] - \\d{4}-\\d{2}-\\d{2}$`, 'm'))
})

test('install links point at this version tag, images at :stable', () => {
  const files = ['README.md', 'compose.yaml', 'site/tikontrol.html', ...readdirSync(new URL('../docs', import.meta.url)).filter((f) => f.endsWith('.md') && f !== 'RELEASING.md').map((f) => `docs/${f}`), ...readdirSync(new URL('../deploy', import.meta.url)).map((f) => `deploy/${f}`)]
  let links = 0
  for (const f of files) {
    const s = read(f)
    for (const m of s.matchAll(/tikontrol\/([^/\s]+)\/deploy\/(install\.rsc|uninstall\.rsc|selfhost\.sh)/g)) { links++; assert.equal(m[1], `v${version}`, `${f}: ${m[0]}`) }
    if (f !== 'docs/DEPLOY.md') assert.doesNotMatch(s, /ghcr\.io\/matejma2ur\/tikontrol:latest/, `${f} should use :stable`)
  }
  assert.ok(links >= 5, `found ${links} install links`)
})

// docs/RELEASING.md step 1: a major release (0.Y.0 before 1.0, X.0.0 after it) gets a "What's new" card. 0.1.0 is the first
// release and has none; patch releases never do.
test('a major release has a What\'s new card dated like its changelog section', () => {
  const pkg = JSON.parse(read('src/ui/package.json')).version as string
  const [x, y, z] = pkg.split('.').map(Number)
  if (pkg === '0.1.0' || z !== 0 || (x > 0 && y !== 0)) return
  const section = new RegExp(`^## \\[${pkg.replaceAll('.', '\\.')}\\] - (\\d{4}-\\d{2}-\\d{2})$`, 'm').exec(read('CHANGELOG.md'))
  if (!section) return
  const card = releases.find((r) => r.version === pkg)
  assert.ok(card, `src/ui/src/lib/whatsnew.ts needs an entry for ${pkg}`)
  assert.equal(card.date, section[1], `the ${pkg} card's date matches CHANGELOG.md`)
})
