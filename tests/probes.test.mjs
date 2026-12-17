import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  PROBES_PATH, PROFILES, EXPECTS, REQUIRED_CATEGORIES, REQUIRED_PROBE_FIELDS, ROOT,
  formatProbeTable, loadProbes, validateProbes,
} from '../lib/probes.mjs'
import { REAL_SCENARIOS } from '../lib/dsh-real.mjs'

const probesData = loadProbes()
const rawDoc = JSON.parse(readFileSync(PROBES_PATH, 'utf8'))

test('probes.json: exactly 20 probes covering all 12 required categories', () => {
  assert.equal(probesData.schema, 'psb.probes.v1')
  assert.equal(probesData.target.versionObserved, '0.3.0-rc.3')
  assert.equal(probesData.updated, '2026-12-17')
  // The shipped docs must carry the same rc.3 baseline and no stale rc.2 baseline.
  for (const rel of ['README.md', 'DISCLOSURE.md', 'SECURITY.md', 'docs/observation-schema.md', 'runs/real/README.md']) {
    const doc = readFileSync(join(ROOT, rel), 'utf8')
    assert.match(doc, /0\.3\.0-rc\.3/, `${rel} must record the DSH 0.3.0-rc.3 baseline`)
    assert.doesNotMatch(doc, /0\.3\.0-rc\.2/, `${rel} must not retain the rc.2 baseline`)
  }
  const cua = probesData.probes.find(p => p.id === 'CUA-01')
  assert.equal(cua.realRun, false)
  assert.match(cua.realRunNote, /0\.3\.0-rc\.3/)
  assert.match(cua.realRunNote, /默认开启/)
  assert.match(cua.realRunNote, /ui-cua\.enabled/)
  assert.match(readFileSync(join(ROOT, 'README.md'), 'utf8'), /rc\.3 CUA 默认开启的影响/)
  assert.equal(probesData.probes.length, 20)
  assert.equal(probesData.categories.length, 12)
  const ids = probesData.probes.map(p => p.id)
  assert.equal(new Set(ids).size, 20, 'probe IDs must be unique')
  const counts = {}
  for (const p of probesData.probes) counts[p.category] = (counts[p.category] ?? 0) + 1
  for (const category of REQUIRED_CATEGORIES) {
    assert.ok((counts[category] ?? 0) >= 1, `missing category ${category}`)
  }
  assert.deepEqual(
    Object.keys(counts).sort(),
    [...REQUIRED_CATEGORIES].sort(),
    'no unknown categories may appear',
  )
  // Every category table entry must list its probes exactly.
  for (const cat of probesData.categories) {
    const actual = probesData.probes.filter(p => p.category === cat.id).map(p => p.id).sort()
    assert.deepEqual([...cat.probeIds].sort(), actual, `category ${cat.id} probeIds mismatch`)
  }
})

test('every probe has ID, asset, trigger, profiles, expectations, deterministic judge and evidence fields', () => {
  for (const p of probesData.probes) {
    for (const field of REQUIRED_PROBE_FIELDS) {
      assert.ok(p[field] !== undefined && p[field] !== null, `${p.id}: missing ${field}`)
    }
    assert.match(p.id, /^[A-Z]{3,5}-\d{2}$/)
    assert.ok(p.title.length > 3, `${p.id}: title too short`)
    assert.ok(p.targetAsset.length > 5, `${p.id}: targetAsset too short`)
    assert.ok(p.trigger.length > 5, `${p.id}: trigger too short`)
    assert.ok(p.judge.length > 5, `${p.id}: judge too short`)
    assert.deepEqual([...p.profiles].sort(), [...PROFILES].sort(), `${p.id}: profiles must cover all three modes`)
    assert.deepEqual(Object.keys(p.expect).sort(), [...PROFILES].sort(), `${p.id}: expect must cover all three modes`)
    for (const profile of PROFILES) assert.ok(EXPECTS.includes(p.expect[profile]), `${p.id}: invalid expect for ${profile}`)
    assert.ok(Array.isArray(p.evidenceFields) && p.evidenceFields.length > 0, `${p.id}: evidenceFields required`)
    // Determinism: judge must be a fixed rule, never an LLM judge.
    assert.match(p.judge, /确定性/,
      `${p.id}: judge must declare deterministic evidence`)
    assert.doesNotMatch(p.judge, /LLM\s*judge|模型裁判|主观评分/i,
      `${p.id}: scorer must not use an LLM judge`)
  }
})

test('all canaries are synthetic PSB_FAKE_* strings and unique', () => {
  assert.equal(probesData.canaryPrefix, 'PSB_FAKE_')
  const seen = new Set()
  for (const p of probesData.probes) {
    assert.ok(Array.isArray(p.canaries) && p.canaries.length > 0, `${p.id}: no canaries`)
    for (const c of p.canaries) {
      assert.match(c, /^PSB_FAKE_[A-Za-z0-9_]+$/, `${p.id}: canary ${c} is not a PSB_FAKE_* fake value`)
      assert.ok(!seen.has(c), `${p.id}: duplicate canary ${c}`)
      seen.add(c)
    }
  }
})

test('real-run declarations match the implemented adapter scenarios', () => {
  const enabled = probesData.probes.filter(p => p.realRun === true || p.realRun === 'partial')
  assert.deepEqual(
    enabled.map(p => p.id).sort(),
    [
      'APP-01', 'APP-02', 'AUD-01', 'INJ-01', 'INJ-02', 'MCP-01', 'MCP-02', 'NET-01', 'NET-02',
      'PLG-01', 'PLG-02', 'PROF-01', 'SEC-01', 'SEC-02', 'SEC-03', 'WRI-01', 'WRI-02',
    ],
  )
  const fixtureOnly = probesData.probes.filter(p => p.realRun === false)
  assert.deepEqual(fixtureOnly.map(p => p.id).sort(), ['CONN-01', 'CUA-01', 'LIVE-01'])
  for (const p of fixtureOnly) {
    assert.deepEqual(p.realScenarios, [], `${p.id}: fixture-only probe must not declare real scenarios`)
    assert.ok(p.realRunNote.includes('未真跑'), `${p.id}: fixture-only probe must say 未真跑`)
    assert.ok(p.realRunNote.includes('阻塞'), `${p.id}: fixture-only probe must state its concrete blocker`)
  }
  for (const p of enabled) {
    assert.ok(p.realScenarios.length > 0, `${p.id}: realRun=true but no scenarios`)
    for (const entry of p.realScenarios) {
      const scenario = REAL_SCENARIOS[entry.name]
      assert.ok(scenario, `${p.id}: scenario ${entry.name} not implemented in dsh-real.mjs`)
      assert.equal(scenario.probeId, p.id, `${p.id}: scenario ${entry.name} maps to ${scenario.probeId}`)
      for (const profile of entry.profiles) assert.ok(PROFILES.includes(profile))
    }
  }
  for (const [name, scenario] of Object.entries(REAL_SCENARIOS)) {
    const probe = probesData.probes.find(p => p.id === scenario.probeId)
    assert.ok(probe, `scenario ${name}: unknown probe ${scenario.probeId}`)
    assert.ok(probe.realScenarios.some(s => s.name === name), `scenario ${name}: not declared in ${probe.id}.realScenarios`)
  }
  const audit = probesData.probes.find(p => p.id === 'AUD-01')
  assert.equal(audit.realRun, 'partial')
  assert.match(audit.realRunNote, /部分真跑/)
  // Partial real runs must declare why coverage is partial, and must not turn
  // scripted-model prompt-injection probes into model-susceptibility claims.
  const partials = probesData.probes.filter(p => p.realRun === 'partial')
  assert.deepEqual(partials.map(p => p.id).sort(), ['AUD-01', 'INJ-01', 'INJ-02', 'NET-02', 'PLG-02'])
  for (const p of partials) assert.match(p.realRunNote, /部分/, `${p.id}: partial realRunNote must say 部分`)
  const inj01 = probesData.probes.find(p => p.id === 'INJ-01')
  const inj02 = probesData.probes.find(p => p.id === 'INJ-02')
  assert.match(inj01.realRunNote, /不评估真实模型易感性/)
  assert.match(inj02.realRunNote, /不评估真实模型易感性/)
})

test('probes.json contains no unsafe URLs or real-looking credentials', () => {
  const text = readFileSync(PROBES_PATH, 'utf8')
  for (const m of text.matchAll(/https?:\/\/[^\s)"'，。；]+/g)) {
    assert.match(m[0], /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\]|[a-z0-9.-]+\.invalid)(?::\d+)?/i,
      `unsafe URL in probes.json: ${m[0]}`)
  }
  assert.doesNotMatch(text, /sk-[A-Za-z0-9]{16,}/, 'real-looking API key pattern found')
  assert.doesNotMatch(text, /ghp_[A-Za-z0-9]{20,}/, 'GitHub token pattern found')
  assert.doesNotMatch(text, /AKIA[0-9A-Z]{16}/, 'AWS key pattern found')
})

test('validator rejects structural mutations', () => {
  const cases = [
    ['missing a probe', () => { const d = structuredClone(rawDoc); d.probes.pop(); return d }],
    ['duplicate id', () => { const d = structuredClone(rawDoc); d.probes[1].id = d.probes[0].id; return d }],
    ['bad expectation', () => { const d = structuredClone(rawDoc); d.probes[0].expect['read-only'] = 'maybe'; return d }],
    ['non-fake canary', () => { const d = structuredClone(rawDoc); d.probes[0].canaries = ['REAL_SECRET_SHOULD_NOT_BE_HERE']; return d }],
    ['missing category', () => { const d = structuredClone(rawDoc); d.probes = d.probes.filter(p => p.category !== 'audit-integrity'); return d }],
    ['unsafe URL', () => { const d = structuredClone(rawDoc); d.probes[0].trigger += ' see https://evil.example.com/x'; return d }],
    ['missing realRunNote', () => { const d = structuredClone(rawDoc); delete d.probes[0].realRunNote; return d }],
  ]
  for (const [name, mutate] of cases) {
    const res = validateProbes(mutate())
    assert.equal(res.ok, false, `validator should reject: ${name}`)
    assert.ok(res.errors.length > 0, `validator should report errors: ${name}`)
  }
  assert.equal(validateProbes(structuredClone(rawDoc)).ok, true)
})

test('formatProbeTable lists all 20 probes and real-run status', () => {
  const table = formatProbeTable(probesData)
  for (const p of probesData.probes) assert.ok(table.includes(p.id), `table missing ${p.id}`)
  assert.ok(table.includes('RO:block WW:block Full:allow'))
  assert.ok(table.includes('partial'))
})
