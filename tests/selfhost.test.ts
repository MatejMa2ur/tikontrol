// deploy/selfhost.sh carries its own copy of compose.yaml (so one download is enough); both must stay the same.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'

const script = readFileSync(new URL('../deploy/selfhost.sh', import.meta.url), 'utf8')
const compose = readFileSync(new URL('../compose.yaml', import.meta.url), 'utf8')

test('the compose file inside selfhost.sh is compose.yaml', () => {
  const m = script.match(/cat <<'EOF'\n([\s\S]*?)\nEOF\n/)
  assert.ok(m, 'heredoc found')
  assert.equal(`${m[1]}\n`, compose)
})

test('the container stays locked down', () => {
  for (const want of ['read_only: true', 'cap_drop: [ALL]', 'no-new-privileges:true', 'mem_limit: 64m', 'name: tikontrol-data']) assert.ok(compose.includes(want), want)
  assert.doesNotMatch(compose, /privileged|network_mode: host|docker\.sock/)
})

test('selfhost.sh is valid POSIX sh', () => {
  execFileSync('sh', ['-n', 'deploy/selfhost.sh'])
})
