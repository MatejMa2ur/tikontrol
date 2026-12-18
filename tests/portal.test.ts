// Run from the repo root: node --test tests/portal.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { httpsUrl, langTag, secretOk, dnsNameOk, translationsWhy, imageType } from '../src/ui/src/lib/portal.ts'

test('portal URLs are https, with a domain name and nothing to escape', () => {
  assert.deepEqual(httpsUrl(' HTTPS://Portal.Example.net:8443/login?site=a&x=1 '), { url: 'https://portal.example.net:8443/login?site=a&x=1', host: 'portal.example.net' })
  assert.deepEqual(httpsUrl('https://portal.example.net'), { url: 'https://portal.example.net', host: 'portal.example.net' })
  for (const bad of ['http://portal.example.net/', 'portal.example.net', 'javascript:alert(1)', 'https://user:pw@portal.example.net/', 'https://portal.example.net/a b',
    'https://portal.example.net/\n', 'https://portal.example.net/"onload=x', 'https://portal.example.net/<x>', 'https://portal.example.net/$(mac)', 'https://portal.example.net/#x',
    'https://192.0.2.1/', 'https://localhost/', 'https://portal.example.net:0/', 'https://portal.example.net:99999/', 'https://', 'https://portal.example.net/é', 'https://portal.example.net/a;url=https://evil.example.net/', 'https://portal.example.net:+443/', 'https://evil.example\\@good.example.net/']) {
    assert.equal(typeof httpsUrl(bad), 'string', bad)
  }
})

test('languages, secrets and DNS names', () => {
  assert.equal(langTag(' DE '), 'de')
  assert.equal(langTag('pt-br'), 'pt-BR')
  assert.equal(langTag('zh-Hant'), 'zh-Hant')
  for (const bad of ['e', 'en_US', 'english', '<x>', '']) assert.equal(langTag(bad), undefined, bad)
  assert.ok(secretOk('guest radius 42'))
  assert.ok(!secretOk('short') && !secretOk('tab\there ok?') && !secretOk('x'.repeat(65)))
  assert.ok(dnsNameOk('wifi.example.net') && !dnsNameOk('wifi') && !dnsNameOk('wifi example.net'))
})

test('translations need distinct valid codes and a title', () => {
  assert.equal(translationsWhy('en', [{ lang: 'de', title: 'Willkommen', message: '' }]), '')
  assert.match(translationsWhy('', [{ lang: 'EN', title: 'x', message: '' }]), /twice/)
  assert.match(translationsWhy('en', [{ lang: 'de', title: ' ', message: '' }]), /title/)
  assert.match(translationsWhy('en', [{ lang: 'd', title: 'x', message: '' }]), /code/)
  assert.match(translationsWhy('en', ['de', 'fr', 'it', 'es', 'nl'].map((lang) => ({ lang, title: 'x', message: '' }))), /at most 5/i)
})

test('image types come from the magic bytes', () => {
  const b = (...x: number[]) => new Uint8Array([...x, ...Array(16).fill(0)])
  assert.equal(imageType(b(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)), 'png')
  assert.equal(imageType(b(0xff, 0xd8, 0xff, 0xe0)), 'jpeg')
  assert.equal(imageType(b(0x52, 0x49, 0x46, 0x46, 1, 0, 0, 0, 0x57, 0x45, 0x42, 0x50)), 'webp')
  assert.equal(imageType(b(0x52, 0x49, 0x46, 0x46, 1, 0, 0, 0, 0x57, 0x41, 0x56, 0x45)), undefined, 'a WAV')
  assert.equal(imageType(new TextEncoder().encode('<svg onload=alert(1)>')), undefined)
  assert.equal(imageType(b(0x47, 0x49, 0x46, 0x38)), undefined, 'GIF')
})
