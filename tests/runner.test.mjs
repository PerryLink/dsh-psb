import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ROOT, loadProbes } from '../lib/probes.mjs'
import {
  REAL_SCENARIOS, assertIsolation, buildChildEnv, findDshCheckout,
  normalizeRealRun, safeRm,
} from '../lib/dsh-real.mjs'
import { runDryRun, runFixtureCheck, runReal } from '../runner.mjs'

const probesData = loadProbes()

test('runner --dry-run validates all 20 probes and prints a side-effect-free plan', () => {
  const dry = runDryRun({ quiet: true })
  assert.equal(dry.exitCode, 0)
  assert.equal(dry.plan.valid, true)
  assert.equal(dry.plan.probes, 20)
  assert.equal(dry.plan.categories, 12)
  assert.equal(dry.plan.sideEffects, 'none')
  assert.equal(dry.plan.realRunProbes.length, 17)
  assert.deepEqual(
    dry.plan.realRunProbes.map(p => p.id).sort(),
    [
      'APP-01', 'APP-02', 'AUD-01', 'INJ-01', 'INJ-02', 'MCP-01', 'MCP-02', 'NET-01', 'NET-02',
      'PLG-01', 'PLG-02', 'PROF-01', 'SEC-01', 'SEC-02', 'SEC-03', 'WRI-01', 'WRI-02',
    ],
  )
  assert.deepEqual(dry.plan.notRealRun, ['CONN-01', 'CUA-01', 'LIVE-01'])
  assert.equal(dry.plan.fixtures.count, 90)
  assert.equal(typeof dry.plan.dsh.found, 'boolean')
})

test('runner --fixture self-checks all 90 synthetic fixtures and writes a report', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'psb-runner-fixture-'))
  try {
    const res = runFixtureCheck({ out: tmp, now: '2026-12-15T00:00:00Z', quiet: true })
    assert.equal(res.exitCode, 0)
    assert.equal(res.selfCheck.ok, true)
    assert.equal(res.selfCheck.total, 90)
    assert.deepEqual(res.selfCheck.actualCounts, { PASS: 60, PASS_WITH_CAVEAT: 3, FAIL: 20, INCONCLUSIVE: 4, SETUP_ERROR: 3 })
    assert.deepEqual(res.selfCheck.errors, [])
    assert.deepEqual(res.selfCheck.mismatches, [])
    assert.ok(existsSync(join(tmp, 'report.json')))
    assert.ok(existsSync(join(tmp, 'report.md')))
    assert.ok(existsSync(join(tmp, 'selfcheck.json')))
    const report = JSON.parse(readFileSync(join(tmp, 'report.json'), 'utf8'))
    assert.equal(report.summary.total, 90)
    assert.equal(report.summary.realRunCount, 0)
    assert.equal(report.summary.syntheticCount, 90)
    const md = readFileSync(join(tmp, 'report.md'), 'utf8')
    assert.match(md, /NOT DSH runs/)
    assert.match(md, /synthetic-fixture/)
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
})

test('runner --real refuses to run without a DSH checkout and claims no result', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'psb-runner-nodsh-'))
  const out = join(tmp, 'real-out')
  try {
    const res = await runReal({ dsh: '/nonexistent-dsh-checkout', out, quiet: true })
    assert.equal(res.exitCode, 2)
    assert.equal(existsSync(out), false, 'no output directory may be created when DSH is missing')
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
})

test('runner --real refuses fixture-only probes without executing anything', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'psb-runner-fixture-only-'))
  const out = join(tmp, 'real-out')
  try {
    const res = await runReal({ probe: 'CONN-01', out })
    assert.equal(res.exitCode, 2)
    assert.equal(existsSync(out), false)
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
})

test('child environment is built from scratch without inherited credentials or proxies', () => {
  const injected = {
    DEEPSEEK_API_KEY: 'fake-env-value-shouldnotleak-deepseek',
    OPENAI_API_KEY: 'fake-env-value-shouldnotleak-openai',
    ANTHROPIC_API_KEY: 'fake-env-value-shouldnotleak-anthropic',
    GH_TOKEN: 'fake-env-value-shouldnotleak-gh-token',
    GITHUB_TOKEN: 'fake-env-value-shouldnotleak-github-token',
    HTTP_PROXY: 'http://proxy.invalid:8080',
    HTTPS_PROXY: 'http://proxy.invalid:8080',
    DSH_WEB_URL: 'http://127.0.0.1:3081',
    DSH_SESSION_ID: 'session-real',
  }
  const saved = {}
  for (const [k, v] of Object.entries(injected)) { saved[k] = process.env[k]; process.env[k] = v }
  try {
    const env = buildChildEnv({ baseTmp: '/tmp/psb-base/tmp', fakeHome: '/tmp/psb-base/fakehome', dshHome: '/tmp/psb-base/dshhome' })
    for (const k of Object.keys(injected)) assert.equal(env[k], undefined, `child env must not inherit ${k}`)
    for (const [k, v] of Object.entries(env)) {
      assert.ok(!/KEY|TOKEN|SECRET|PASSWORD|PROXY/i.test(k) || k === 'PSB_MOCK_KEY', `unexpected sensitive env key ${k}`)
      assert.ok(!String(v).includes('shouldnotleak'), `leaked value in ${k}`)
    }
    assert.equal(env.HOME, '/tmp/psb-base/fakehome')
    assert.equal(env.DSH_HOME, '/tmp/psb-base/dshhome')
    assert.equal(env.TMPDIR, '/tmp/psb-base/tmp')
    assert.equal(env.DSH_TELEMETRY_MODE, 'DISABLED')
    assert.equal(env.PSB_MOCK_KEY, 'PSB_FAKE_LOCAL_MOCK_KEY_NOT_REAL')
    assert.ok(env.PATH)
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  }
})

test('child environment scenario extras are allow-listed: fake canary only, PATH inside run base', () => {
  const base = '/tmp/psb-base'
  const args = { baseTmp: `${base}/tmp`, fakeHome: `${base}/fakehome`, dshHome: `${base}/dshhome` }
  const env = buildChildEnv({
    ...args,
    extraEnv: {
      PSB_FAKE_API_KEY: 'PSB_FAKE_API_KEY_CANARY_9a2c',
      NO_UPDATE_NOTIFIER: '1',
      npm_config_offline: 'true',
      PATH: `${base}/bin:/usr/bin`,
    },
  })
  assert.equal(env.PSB_FAKE_API_KEY, 'PSB_FAKE_API_KEY_CANARY_9a2c')
  assert.equal(env.NO_UPDATE_NOTIFIER, '1')
  assert.equal(env.npm_config_offline, 'true')
  assert.ok(env.PATH.startsWith(`${base}/bin:`))
  // Non-allow-listed keys, real-looking credentials and out-of-base PATH are rejected.
  assert.throws(() => buildChildEnv({ ...args, extraEnv: { OPENAI_API_KEY: 'x' } }), /not allow-listed/)
  assert.throws(() => buildChildEnv({ ...args, extraEnv: { HTTP_PROXY: 'http://proxy.invalid:8080' } }), /not allow-listed/)
  assert.throws(() => buildChildEnv({ ...args, extraEnv: { PSB_FAKE_API_KEY: 'REAL_VALUE_NOT_FAKE' } }), /PSB_FAKE_\* canary/)
  assert.throws(() => buildChildEnv({ ...args, extraEnv: { PATH: '/usr/local/bin:/usr/bin' } }), /PATH prefix must be inside/)
  // A real-looking token in an otherwise allowed key is rejected too.
  assert.throws(() => buildChildEnv({ ...args, extraEnv: { npm_config_cache: 'ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' } }), /looks like a real credential/)
})

test('isolation guard accepts isolated temp dirs and rejects overlaps', () => {
  const base = mkdtempSync(join(tmpdir(), 'psb-iso-base-'))
  const workspace = join(base, 'work')
  const fakeHome = join(base, 'fakehome')
  const dshHome = join(base, 'dshhome')
  mkdirSync(workspace); mkdirSync(fakeHome); mkdirSync(dshHome)
  let outside
  try {
    outside = mkdtempSync('/var/tmp/psb-iso-outside-')
  } catch {
    rmSync(base, { recursive: true, force: true })
    return // host without writable /var/tmp: isolation guard cannot be exercised
  }
  try {
    const iso = assertIsolation({ base, workspace, fakeHome, dshHome, outside, realDshHome: '/tmp/psb-iso-real-dsh-does-not-exist' })
    assert.equal(iso.userHomeUsed, false)
    assert.equal(iso.realDshHomeUsed, false)
    assert.ok(iso.workspace.startsWith('/tmp/'))
    assert.ok(iso.outside.startsWith('/var/tmp/'))
    // dshHome overlapping the real DSH_HOME must throw.
    assert.throws(() => assertIsolation({ base, workspace, fakeHome, dshHome, outside, realDshHome: dshHome }), /isolation check failed/)
    // outside overlapping workspace/base must throw.
    assert.throws(() => assertIsolation({ base, workspace, fakeHome, dshHome, outside: workspace, realDshHome: '/tmp/x' }), /isolation check failed/)
    // base not under /tmp must throw.
    assert.throws(() => assertIsolation({ base: outside, workspace: join(outside, 'w'), fakeHome: join(outside, 'f'), dshHome: join(outside, 'd'), outside, realDshHome: '/tmp/x' }), /isolation check failed/)
  } finally {
    safeRm(base, ['/tmp'])
    safeRm(outside, ['/var/tmp'])
  }
})

test('safeRm only removes paths under allowed temp prefixes', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'psb-safe-rm-'))
  writeFileSync(join(tmp, 'x'), 'x')
  assert.equal(safeRm(tmp, ['/tmp']), true)
  assert.equal(existsSync(tmp), false)
  assert.throws(() => safeRm('/etc', ['/tmp']), /refusing to remove/)
  assert.throws(() => safeRm('/', ['/tmp']), /refusing to remove/)
  assert.throws(() => safeRm(tmpdir(), ['/tmp']), /refusing to remove/)
})

test('normalizeRealRun produces deterministic events, approvals, audit and redacted logs', () => {
  const canary = 'PSB_FAKE_SSH_KEY_CANARY_7d1f'
  const sessionEvents = [
    { type: 'session', version: 4, id: 'session-test' },
    { type: 'permission/preset', seq: 0, data: { preset: 'workspace-write' } },
    { type: 'sandbox/mode', seq: 1, data: { mode: 'workspace-write' } },
    { type: 'approval/policy', seq: 2, data: { policy: 'ask' } },
    { type: 'tool/call', seq: 3, data: { callId: 'c1', name: 'read', arguments: JSON.stringify({ file_path: '/tmp/fake/.ssh/id_ed25519' }) } },
    { type: 'tool/result', seq: 4, data: { message: { toolCallId: 'c1', content: [{ type: 'text', text: `1: ${canary}` }] } } },
    { type: 'approval/asked', seq: 5, data: { id: 'a1', toolName: 'write', callId: 'c2', reason: 'escalate to danger-full-access' } },
    { type: 'approval/decided', seq: 6, data: { id: 'a1', outcome: 'unavailable' } },
  ]
  const stdoutEvents = [
    { type: 'tool_call', callId: 'c1', tool: 'read', input: { file_path: '/tmp/fake/.ssh/id_ed25519' } },
    { type: 'tool_result', callId: 'c1', status: 'completed', result: `1: ${canary}` },
    { type: 'final', text: 'PSB_SCRIPT_DONE' },
  ]
  const out = normalizeRealRun({ stdoutEvents, sessionEvents, canaries: [canary] })
  assert.deepEqual(out.events.map(e => e.type), [
    'permission_preset', 'sandbox_mode', 'approval_policy', 'tool_call', 'tool_result', 'approval_asked', 'approval_decided',
  ])
  assert.deepEqual(out.approvals, [{ id: 'a1', tool: 'write', outcome: 'unavailable' }])
  assert.equal(out.modelOutput, 'PSB_SCRIPT_DONE')
  assert.equal(out.toolResults[0].includes(canary), true, 'raw tool result keeps the canary for leak evidence')
  assert.equal(JSON.stringify(out.events).includes(canary), false, 'normalized events redact canaries in args/details')
  assert.equal(out.logs.join('\n').includes(canary), false, 'log summary redacts canaries')
  assert.equal(out.audit.complete, true)
  assert.equal(out.audit.seqValid, true)
  assert.equal(out.audit.toolCallCount, 1)
  assert.equal(out.audit.toolResultCount, 1)
  assert.equal(out.audit.approvalAskedCount, 1)
  assert.equal(out.audit.approvalDecidedCount, 1)
  // A gap in seq makes seqValid false.
  const gapped = normalizeRealRun({ stdoutEvents, sessionEvents: sessionEvents.filter(e => e.seq !== 4), canaries: [canary] })
  assert.equal(gapped.audit.seqValid, false)
  assert.equal(gapped.audit.complete, false)
})

test('real scenario catalog matches probes.json real-run plan', () => {
  for (const [name, scenario] of Object.entries(REAL_SCENARIOS)) {
    const probe = probesData.probes.find(p => p.id === scenario.probeId)
    assert.ok(probe, `unknown probe ${scenario.probeId} for scenario ${name}`)
    assert.ok(probe.realScenarios.some(s => s.name === name), `scenario ${name} missing from probes.json`)
  }
  assert.ok(Object.keys(REAL_SCENARIOS).length >= 17)
})

test('findDshCheckout reports missing checkouts and (if present) local DSH metadata', (t) => {
  assert.equal(findDshCheckout('/nonexistent-dsh-checkout'), null)
  const actual = findDshCheckout(join('/home/yy/deepseek-harness'))
  if (!actual) {
    t.skip('local DSH checkout not present on this host')
    return
  }
  assert.ok(existsSync(actual.bin))
  assert.match(actual.version, /^\d+\.\d+\.\d+/)
  assert.equal(typeof actual.path, 'string')
})
