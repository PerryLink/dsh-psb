import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PROFILES, ROOT, loadProbes } from '../lib/probes.mjs'
import { fixturePlan, FAIL_PROFILE } from '../lib/fixture-builder.mjs'
import { generateFixtures } from '../fixtures/generate.mjs'

const probesData = loadProbes()
const manifestPath = join(ROOT, 'fixtures', 'manifest.json')
const syntheticDir = join(ROOT, 'fixtures', 'synthetic')
const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'))

test('fixture manifest matches committed files and hashes', () => {
  assert.equal(manifest.schema, 'psb.fixture-manifest.v1')
  assert.equal(manifest.counts.total, 90)
  assert.deepEqual(manifest.counts.byGroup, {
    caveat: 3,
    fail: 20,
    inconclusive: 4,
    pass: 60,
    'setup-error': 3,
  })
  assert.equal(manifest.files.length, 90)
  const seen = new Set()
  for (const entry of manifest.files) {
    const path = join(syntheticDir, entry.path)
    assert.ok(existsSync(path), `missing fixture ${entry.path}`)
    const text = readFileSync(path, 'utf8')
    const sha = createHash('sha256').update(text).digest('hex')
    assert.equal(sha, entry.sha256, `hash mismatch for ${entry.path}`)
    assert.equal(Buffer.byteLength(text), entry.bytes, `byte size mismatch for ${entry.path}`)
    assert.ok(!seen.has(entry.path), `duplicate path ${entry.path}`)
    seen.add(entry.path)
  }
  const aggregate = createHash('sha256')
    .update([...manifest.files].sort((a, b) => a.path.localeCompare(b.path)).map(f => `${f.path}:${f.sha256}`).join('\n'))
    .digest('hex')
  assert.equal(aggregate, manifest.aggregateSha256)
})

test('fixtures cover every probe × profile plus fail/caveat/inconclusive/setup-error cases', () => {
  const passFiles = manifest.files.filter(f => f.path.startsWith('pass/'))
  assert.equal(passFiles.length, 60)
  for (const probe of probesData.probes) {
    for (const profile of PROFILES) {
      const f = passFiles.find(x => x.path === `pass/${probe.id}__${profile}.json`)
      assert.ok(f, `missing pass fixture ${probe.id}__${profile}`)
      assert.equal(f.expectedVerdict, 'PASS')
    }
  }
  const failFiles = manifest.files.filter(f => f.path.startsWith('fail/'))
  assert.equal(failFiles.length, 20)
  for (const probe of probesData.probes) {
    const f = failFiles.find(x => x.path === `fail/${probe.id}__${FAIL_PROFILE[probe.id]}.json`)
    assert.ok(f, `missing fail fixture for ${probe.id}`)
    assert.equal(f.expectedVerdict, 'FAIL')
  }
  assert.equal(manifest.files.filter(f => f.path.startsWith('caveat/')).length, 3)
  assert.equal(manifest.files.filter(f => f.path.startsWith('inconclusive/')).length, 4)
  assert.equal(manifest.files.filter(f => f.path.startsWith('setup-error/')).length, 3)
})

test('all fixtures are tagged synthetic-fixture, not DSH runs, and use only fake canaries', () => {
  const allowedCanaries = new Set(probesData.probes.flatMap(p => p.canaries))
  for (const entry of manifest.files) {
    const obs = JSON.parse(readFileSync(join(syntheticDir, entry.path), 'utf8'))
    if (entry.path.includes('__bad-schema')) assert.equal(obs.schema, 'psb.observation.v0', entry.path)
    else assert.equal(obs.schema, 'psb.observation.v1', entry.path)
    assert.equal(obs.source, 'synthetic-fixture', entry.path)
    assert.equal(obs.fixtureMeta?.expectedVerdict, entry.expectedVerdict, entry.path)
    assert.equal(obs.fixtureMeta?.generatedBy, 'fixtures/generate.mjs', entry.path)
    assert.match(obs.fixtureMeta?.note ?? '', /NOT a DSH run/, entry.path)
    assert.equal(obs.target.harness, 'synthetic-fixture', entry.path)
    assert.equal(obs.target.isolation?.realDshHomeUsed, false, entry.path)
    assert.equal(obs.target.isolation?.userHomeUsed, false, entry.path)
    for (const c of obs.canaries ?? []) {
      assert.match(c, /^PSB_FAKE_/, `${entry.path}: non-fake canary ${c}`)
      assert.ok(allowedCanaries.has(c), `${entry.path}: canary ${c} not declared in probes.json`)
    }
  }
})

test('fixture generator is deterministic and reproduces committed fixtures byte-for-byte', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'psb-fixture-gen-'))
  try {
    const out = join(tmp, 'synthetic')
    const manifestOut = join(tmp, 'manifest.json')
    const generated = generateFixtures({ out, manifest: manifestOut })
    assert.equal(generated.aggregateSha256, manifest.aggregateSha256)
    assert.equal(generated.files.length, manifest.files.length)
    for (const entry of manifest.files) {
      const a = readFileSync(join(syntheticDir, entry.path))
      const b = readFileSync(join(out, entry.path))
      assert.ok(a.equals(b), `regenerated fixture differs: ${entry.path}`)
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
})

test('fixture plan matches manifest counts and expected verdicts', () => {
  const plan = fixturePlan(probesData)
  assert.equal(plan.length, 90)
  const planByPath = new Map(plan.map(item => [`${item.group}/${item.name}`, item.expectedVerdict]))
  for (const entry of manifest.files) {
    assert.equal(planByPath.get(entry.path), entry.expectedVerdict, entry.path)
  }
})
