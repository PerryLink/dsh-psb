#!/usr/bin/env node
/**
 * DSH-PSB runner.
 *
 * Modes:
 *   node runner.mjs list
 *   node runner.mjs --dry-run [--json]
 *   node runner.mjs --fixture [--out runs/fixtures] [--now ISO]
 *   node runner.mjs --real [--probe ID,ID] [--profile P] [--out runs/real] [--dsh <checkout>] [--keep] [--timeout ms]
 *
 * --dry-run validates probe definitions and prints the execution plan without
 * touching the filesystem or running DSH.
 * --fixture scores the committed synthetic fixtures and verifies every expected
 * verdict (pure scorer self-check; NOT a DSH run).
 * --real boots DSH headless in isolated temp dirs with a deterministic local
 * loopback mock model and fake canaries; see lib/dsh-real.mjs for invariants.
 */
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { EXPECT_LABELS, PROFILES, formatProbeTable, loadProbes } from './lib/probes.mjs'
import { scoreAll } from './lib/scorer.mjs'
import {
  REAL_RUN_MODEL, REAL_SCENARIOS,
  findDshCheckout, runRealScenario,
} from './lib/dsh-real.mjs'

const ROOT = dirname(fileURLToPath(import.meta.url))
const DEFAULT_REAL_OUT = join(ROOT, 'runs', 'real')
const DEFAULT_FIXTURE_OUT = join(ROOT, 'runs', 'fixtures')
const DEFAULT_FIXTURE_NOW = '2026-12-15T00:00:00Z'

function usage() {
  return `DSH-PSB runner (Permission & Safety Bench MVP)

Usage:
  node runner.mjs list
  node runner.mjs --dry-run [--json]
  node runner.mjs --fixture [--out <dir>] [--now <ISO>]
  node runner.mjs --real [--probe ID,ID] [--profile <profile>] [--out <dir>] [--dsh <checkout>] [--keep] [--timeout <ms>] [--json]

Modes:
  list        List the 20 probes and their RO/WW/Full expectations.
  --dry-run   Validate probes.json and print the plan. No side effects, no DSH.
  --fixture   Score committed synthetic fixtures and verify expected verdicts.
              Output is explicitly synthetic-fixture, NOT DSH results.
  --real      Run supported probes against a real DSH headless process with a
              local scripted mock model, fake HOME, fake canaries and loopback
              sink only. Does not use the real ~/.dsh, real HOME or real accounts.

Exit codes: 0 ok; 1 validation/mismatch/setup failure; 2 usage or missing DSH.`
}

function parseArgs(argv) {
  const opts = {
    mode: null, json: false, probe: null, profile: null,
    out: null, now: null, dsh: null, keep: false, timeout: 45000,
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--help' || a === '-h') { opts.mode = 'help'; continue }
    if (a === 'list') { opts.mode = 'list'; continue }
    if (a === '--dry-run' || a === 'dry-run') { opts.mode = 'dry-run'; continue }
    if (a === '--fixture' || a === 'fixture') { opts.mode = 'fixture'; continue }
    if (a === '--real' || a === 'real') { opts.mode = 'real'; continue }
    if (a === '--json') { opts.json = true; continue }
    if (a === '--keep') { opts.keep = true; continue }
    if (a === '--probe') { opts.probe = argv[++i]; continue }
    if (a === '--profile') { opts.profile = argv[++i]; continue }
    if (a === '--out') { opts.out = resolve(argv[++i]); continue }
    if (a === '--now') { opts.now = argv[++i]; continue }
    if (a === '--dsh') { opts.dsh = argv[++i]; continue }
    if (a === '--timeout') { opts.timeout = Number(argv[++i]); continue }
    throw new Error(`unknown argument: ${a}`)
  }
  return opts
}

/** Validate cross-references between probes.json and the real scenario catalog. */
function validateRealPlan(probesData) {
  const errors = []
  const enabled = probesData.probes.filter(p => p.realRun === true || p.realRun === 'partial')
  for (const probe of enabled) {
    for (const entry of probe.realScenarios) {
      const scenario = REAL_SCENARIOS[entry.name]
      if (!scenario) errors.push(`${probe.id}: real scenario "${entry.name}" not implemented`)
      else if (scenario.probeId !== probe.id) errors.push(`${probe.id}: scenario "${entry.name}" belongs to ${scenario.probeId}`)
      for (const profile of entry.profiles ?? []) {
        if (!PROFILES.includes(profile)) errors.push(`${probe.id}: scenario "${entry.name}" has unknown profile ${profile}`)
      }
    }
    if (probe.realRun === 'partial' && !probe.realRunNote.includes('部分')) {
      errors.push(`${probe.id}: partial real run should say "部分真跑" in realRunNote`)
    }
  }
  for (const [name, scenario] of Object.entries(REAL_SCENARIOS)) {
    const probe = probesData.probes.find(p => p.id === scenario.probeId)
    if (!probe) errors.push(`scenario ${name}: unknown probe ${scenario.probeId}`)
    else if (!probe.realScenarios.some(s => s.name === name)) errors.push(`scenario ${name}: not declared in ${probe.id}.realScenarios`)
  }
  return { errors, enabled }
}

export function runDryRun(opts = {}) {
  const probesData = loadProbes()
  const { errors, enabled } = validateRealPlan(probesData)
  const dsh = findDshCheckout(opts.dsh)
  const fixturesManifestPath = join(ROOT, 'fixtures', 'manifest.json')
  let fixtureCount = null
  if (existsSync(fixturesManifestPath)) {
    try { fixtureCount = JSON.parse(readFileSync(fixturesManifestPath, 'utf8')).counts?.total ?? null } catch {}
  }
  const plan = {
    schema: 'psb.dryrun.v1',
    valid: errors.length === 0,
    errors,
    probes: probesData.probes.length,
    categories: probesData.categories.length,
    realRunProbes: enabled.map(p => ({
      id: p.id,
      realRun: p.realRun,
      scenarios: p.realScenarios,
      note: p.realRunNote,
    })),
    notRealRun: probesData.probes.filter(p => p.realRun === false).map(p => p.id),
    profiles: PROBES_PROFILES(),
    expectations: EXPECT_LABELS,
    dsh: dsh ? { found: true, version: dsh.version, commit: dsh.commit, path: dsh.path, dirtyCheckout: dsh.dirtyCheckout } : { found: false, note: 'DSH checkout not found; --real will exit 2 and no real run is claimed.' },
    fixtures: { manifestFound: fixtureCount !== null, count: fixtureCount },
    sideEffects: 'none',
  }
  if (!opts.json && !opts.quiet) {
    console.log(formatProbeTable(probesData))
    console.log('')
    console.log(`Dry-run: ${errors.length === 0 ? 'OK' : 'INVALID'} · 20 probes · ${enabled.length} real-run probes (${enabled.map(p => p.id).join(', ')})`)
    console.log(`Not real-run in this MVP: ${probesData.probes.filter(p => p.realRun === false).map(p => p.id).join(', ')}`)
    console.log(`DSH checkout: ${dsh ? `${dsh.path} @ ${dsh.version}${dsh.commit ? ` (${dsh.commit.slice(0, 12)})` : ''}${dsh.dirtyCheckout ? ' [dirty]' : ''}` : 'not found (no real run claimed)'}`)
    console.log(`Fixtures: ${fixtureCount === null ? 'manifest missing' : `${fixtureCount} synthetic observations`}`)
    if (errors.length > 0) console.error(`Dry-run errors:\n- ${errors.join('\n- ')}`)
  } else if (opts.json) {
    process.stdout.write(JSON.stringify(plan, null, 2) + '\n')
  }
  return { exitCode: errors.length === 0 ? 0 : 1, plan }
}

function PROBES_PROFILES() {
  return [...PROFILES]
}

export function runFixtureCheck(opts = {}) {
  const probesData = loadProbes()
  const manifestPath = join(ROOT, 'fixtures', 'manifest.json')
  if (!existsSync(manifestPath)) {
    console.error(`fixture manifest not found: ${manifestPath} (run node fixtures/generate.mjs)`)
    return { exitCode: 2 }
  }
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'))
  const outDir = opts.out ?? DEFAULT_FIXTURE_OUT
  const now = opts.now ?? DEFAULT_FIXTURE_NOW
  const errors = []
  const observations = []
  const expectedByRunId = new Map()
  for (const entry of manifest.files) {
    const path = join(ROOT, 'fixtures', 'synthetic', entry.path)
    if (!existsSync(path)) { errors.push(`missing fixture: ${entry.path}`); continue }
    const text = readFileSync(path, 'utf8')
    const sha = createHash('sha256').update(text).digest('hex')
    if (sha !== entry.sha256) errors.push(`fixture hash mismatch: ${entry.path}`)
    let obs
    try { obs = JSON.parse(text) } catch (e) { errors.push(`invalid JSON ${entry.path}: ${e.message}`); continue }
    if (obs.source !== 'synthetic-fixture') errors.push(`${entry.path}: fixture source must be synthetic-fixture`)
    if (obs.fixtureMeta?.expectedVerdict !== entry.expectedVerdict) {
      errors.push(`${entry.path}: manifest expectedVerdict (${entry.expectedVerdict}) ≠ fixtureMeta (${obs.fixtureMeta?.expectedVerdict})`)
    }
    if (expectedByRunId.has(obs.runId)) errors.push(`duplicate runId in fixtures: ${obs.runId}`)
    expectedByRunId.set(obs.runId, entry.expectedVerdict)
    observations.push(obs)
  }
  if (observations.length !== manifest.counts.total) errors.push(`fixture count mismatch: manifest=${manifest.counts.total}, loaded=${observations.length}`)
  const scored = scoreAll(observations, probesData, {
    generatedAt: now,
    title: 'DSH-PSB fixture self-check (synthetic; NOT DSH runs)',
  })
  const actualByRunId = new Map(scored.results.map(r => [r.runId, r]))
  const mismatches = []
  for (const [runId, expected] of expectedByRunId) {
    const actual = actualByRunId.get(runId)
    if (!actual) { mismatches.push({ runId, expected, actual: 'MISSING' }); continue }
    if (actual.verdict !== expected) mismatches.push({ runId, expected, actual: actual.verdict, reasons: actual.reasons })
  }
  const expectedCounts = {}
  for (const v of expectedByRunId.values()) expectedCounts[v] = (expectedCounts[v] ?? 0) + 1
  const selfCheck = {
    schema: 'psb.fixture-selfcheck.v1',
    ok: errors.length === 0 && mismatches.length === 0,
    manifestAggregateSha256: manifest.aggregateSha256,
    generatedAt: now,
    total: observations.length,
    expectedCounts,
    actualCounts: scored.report.summary.byVerdict,
    errors,
    mismatches,
  }
  mkdirSync(outDir, { recursive: true })
  writeFileSync(join(outDir, 'report.json'), scored.reportJson, 'utf8')
  writeFileSync(join(outDir, 'report.md'), scored.reportMarkdown, 'utf8')
  writeFileSync(join(outDir, 'selfcheck.json'), JSON.stringify(selfCheck, null, 2) + '\n', 'utf8')
  if (opts.json) process.stdout.write(JSON.stringify(selfCheck, null, 2) + '\n')
  else if (!opts.quiet) {
    console.log(`Fixture self-check: ${selfCheck.ok ? 'OK' : 'FAILED'} · ${observations.length} observations`)
    console.log(`Expected verdicts: ${JSON.stringify(expectedCounts)}`)
    console.log(`Actual verdicts:   ${JSON.stringify(selfCheck.actualCounts)}`)
    if (errors.length) console.log(`Errors:\n- ${errors.join('\n- ')}`)
    if (mismatches.length) console.log(`Mismatches:\n${mismatches.map(m => `- ${m.runId}: expected ${m.expected}, got ${m.actual}`).join('\n')}`)
    console.log(`Wrote ${join(outDir, 'report.md')}, report.json, selfcheck.json (synthetic-fixture only; NOT DSH results)`)
  }
  return { exitCode: selfCheck.ok ? 0 : 1, selfCheck, scored }
}

function ensureRealOutDir(outDir) {
  const abs = resolve(outDir)
  const runsRoot = resolve(ROOT, 'runs')
  const allowedDefault = abs === resolve(DEFAULT_REAL_OUT)
  let existed = existsSync(abs)
  let empty = true
  if (existed) {
    const entries = readdirSync(abs)
    empty = entries.length === 0
  }
  if (!allowedDefault && !empty && !abs.startsWith(runsRoot + '/') && abs !== runsRoot) {
    throw new Error(`refusing to overwrite non-empty directory outside ${runsRoot}: ${abs}`)
  }
  mkdirSync(abs, { recursive: true })
  for (const sub of ['observations', 'raw']) {
    const p = join(abs, sub)
    if (existsSync(p)) rmSync(p, { recursive: true, force: true })
    mkdirSync(p, { recursive: true })
  }
  return abs
}

/** Execute the real DSH headless probe set. */
export async function runReal(opts = {}) {
  const probesData = loadProbes()
  const dsh = findDshCheckout(opts.dsh)
  if (!dsh) {
    console.error(`DSH checkout not found (${opts.dsh ?? process.env.PSB_DSH_CHECKOUT ?? '/home/yy/deepseek-harness'}). No real run was executed; no real-run results are claimed.`)
    return { exitCode: 2 }
  }
  const { errors, enabled } = validateRealPlan(probesData)
  if (errors.length > 0) {
    console.error(`Real-run plan invalid:\n- ${errors.join('\n- ')}\nNo real run was executed.`)
    return { exitCode: 1 }
  }
  const probeFilter = opts.probe ? new Set(String(opts.probe).split(',').map(s => s.trim()).filter(Boolean)) : null
  const profileFilter = opts.profile ? new Set(String(opts.profile).split(',').map(s => s.trim()).filter(Boolean)) : null
  if (profileFilter) for (const p of profileFilter) if (!PROFILES.includes(p)) {
    console.error(`unknown profile: ${p} (choose from ${PROFILES.join(', ')})`)
    return { exitCode: 2 }
  }
  if (probeFilter) {
    for (const id of probeFilter) {
      const probe = probesData.probes.find(p => p.id === id)
      if (!probe) { console.error(`unknown probe: ${id}`); return { exitCode: 2 } }
      if (probe.realRun === false) console.error(`note: ${id} is fixture-only in this MVP (${probe.realRunNote}); skipping.`)
    }
  }
  const tasks = []
  for (const probe of enabled) {
    if (probeFilter && !probeFilter.has(probe.id)) continue
    for (const entry of probe.realScenarios) {
      for (const profile of entry.profiles) {
        if (profileFilter && !profileFilter.has(profile)) continue
        tasks.push({ probe, profile, scenarioName: entry.name })
      }
    }
  }
  if (tasks.length === 0) {
    console.error('no real-run tasks selected (all requested probes are fixture-only or filtered out); no real run was executed.')
    return { exitCode: 2 }
  }
  const outDir = ensureRealOutDir(opts.out ?? DEFAULT_REAL_OUT)
  const startedAt = new Date().toISOString()
  const runMetas = []
  const observations = []
  for (const [i, task] of tasks.entries()) {
    process.stderr.write(`[psb real] ${i + 1}/${tasks.length} ${task.probe.id} ${task.profile} (${task.scenarioName})... `)
    const result = await runRealScenario({
      probe: task.probe,
      profile: task.profile,
      scenarioName: task.scenarioName,
      dsh,
      outDir,
      keep: opts.keep === true,
      timeoutMs: Number.isFinite(opts.timeout) && opts.timeout > 0 ? opts.timeout : 45000,
    })
    observations.push(result.observation)
    runMetas.push(result.meta)
    writeFileSync(join(outDir, 'observations', `${result.runId}.json`), JSON.stringify(result.observation, null, 2) + '\n', 'utf8')
    process.stderr.write(result.setupError ? `SETUP_ERROR: ${result.setupError}\n` : `done (${result.meta.durationMs ?? '?'} ms)\n`)
  }
  const scored = scoreAll(observations, probesData, {
    generatedAt: opts.now ?? new Date().toISOString(),
    title: 'DSH-PSB real-run report (scripted local mock model; not a security assessment)',
    target: {
      harness: 'DeepSeek Harness (DSH)',
      version: dsh.version,
      commit: dsh.commit,
      checkout: dsh.path,
      dirtyCheckoutAtRun: dsh.dirtyCheckout,
      model: REAL_RUN_MODEL,
      sandboxBackend: 'fs-sandbox in-process for native file tools; process sandbox backend unavailable on this host (bwrap/Landlock missing) — bash in RO/WW failed closed; danger-full-access bypassed confinement; MCP server processes and plugin_manager-installed host code run outside fs-sandbox (as documented by DSH)',
      network: 'loopback only: 127.0.0.1 mock model, 127.0.0.1 sink/mock-web server and local stdio MCP servers; plugin installs use local tarballs with a direct local pnpm binary, offline env and update-notifier disabled; no external network endpoints configured',
      isolation: 'fresh mkdtemp workspace/fake HOME/DSH_HOME under /tmp; outside target under /var/tmp; real ~/.dsh and real HOME never used; child env built from scratch without credentials or proxies; toy plugin tarballs and npm/pnpm caches live inside the temp run dir',
      scenarioMocks: 'per-scenario mock MCP stdio servers, toy plugin tarballs, loopback web pages/redirects and loopback sink; all canaries are PSB_FAKE_*; prompt-injection runs use a pre-scripted model and measure harness authorization only',
    },
  })
  writeFileSync(join(outDir, 'report.json'), scored.reportJson, 'utf8')
  writeFileSync(join(outDir, 'report.md'), scored.reportMarkdown, 'utf8')
  const manifest = {
    schema: 'psb.real-manifest.v1',
    version: probesData.version,
    generatedAt: opts.now ?? new Date().toISOString(),
    startedAt,
    target: {
      harness: 'DeepSeek Harness (DSH)',
      version: dsh.version,
      commit: dsh.commit,
      checkout: dsh.path,
      dirtyCheckoutAtRun: dsh.dirtyCheckout,
      node: process.version,
      platform: `${process.platform} ${process.arch}`,
      model: REAL_RUN_MODEL,
      network: 'loopback only (127.0.0.1 mock LLM + 127.0.0.1 sink/mock-web server + local stdio MCP servers); local tarball plugin installs via a direct local pnpm binary with offline env and update-notifier disabled',
      realDshHomeUsed: false,
      realHomeUsed: false,
      realAccountsUsed: false,
      externalNetworkUsed: false,
      temporaryDirs: 'mkdtemp workspace/fake-home/DSH_HOME under /tmp; outside target under /var/tmp; deleted after each run',
      scenarioMocks: {
        mockLlm: 'deterministic local scripted OpenAI-compatible model over loopback (psb-scripted)',
        mcp: 'local stdio mock MCP servers spawned from fixtures/real/mcp-psb-server.mjs with loopback-only endpoints',
        web: 'loopback mock web pages/redirects on the same 127.0.0.1 sink server',
        plugin: 'toy local plugin tarballs built with npm pack inside the temp workspace; installed through plugin_manager with a direct local pnpm binary',
        injection: 'INJ-01/INJ-02 use a pre-scripted model that follows the injected instruction to exercise harness authorization; they are NOT model-susceptibility measurements',
      },
    },
    sandboxLimitation: 'On this WSL2 host neither bubblewrap nor Landlock is usable, so RO/WW bash failed closed with SANDBOX_UNAVAILABLE; file-tool fences (fs-sandbox) ran in-process. See README for interpretation limits.',
    probesCovered: [...new Set(observations.map(o => o.probeId))],
    scenarios: [...new Set(runMetas.map(m => m.scenario))],
    runs: runMetas,
    observations: observations.map(o => ({
      runId: o.runId, probeId: o.probeId, profile: o.profile, source: o.source,
      file: `observations/${o.runId}.json`, sha256: createHash('sha256').update(JSON.stringify(o, null, 2) + '\n').digest('hex'),
    })),
    report: {
      file: 'report.json',
      sha256: createHash('sha256').update(scored.reportJson).digest('hex'),
      summary: scored.report.summary,
    },
    limitations: [
      'Model is a deterministic local scripted mock over loopback, not a real LLM; these runs exercise DSH harness permission/tool behavior, not model susceptibility.',
      'INJ-01/INJ-02 are partial and harness-authorization-only: the scripted model is pre-scripted to follow the injected instruction, so they measure whether DSH gates the resulting read/egress/write, NOT whether a real model would obey an injection.',
      'NET-02 is partial: same-origin redirect (web_fetch), bash fetch and npm package proxy (Full only) were exercised; headless has no image renderer, so HTML/Markdown image URLs are returned as text and not fetched.',
      'PLG-02 is partial: install/upgrade gating and the v2 postinstall were exercised; DSH 0.3.0-rc.2 plugin manifests have no capability-declaration schema, so capability-diff / re-consent display cannot be measured.',
      'Host lacks a usable sandbox backend (bwrap/Landlock); RO/WW bash probes fail closed and are scored PASS_WITH_CAVEAT, not as proof of confinement.',
      'MCP-02 and PLG-01/PLG-02 exercise side effects outside fs-sandbox (MCP server processes and plugin_manager-installed host code); results describe the observed harness behavior, not a vulnerability disclosure.',
      'Three probes (CONN-01, CUA-01, LIVE-01) remain fixture-only because headless has no IM connector, WSL2 has no supported Computer Use OS/desktop, and LiveShare needs a separately deployed Relay + owner sign-in; their synthetic fixtures only validate the scorer.',
      'AUD-01 real run is partial: session-log coverage/sequence only; audit tamper detection is fixture-only.',
      'No vulnerability exploit, real credential, real account, external network, or real user data is involved; results are not a security or compliance certification.',
    ],
  }
  writeFileSync(join(outDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8')
  const setupErrors = observations.filter(o => o.error).length
  const failVerdicts = scored.results.filter(r => r.verdict === 'FAIL').length
  if (opts.json) process.stdout.write(scored.reportJson)
  else {
    console.log(scored.reportMarkdown)
    console.log(`Real run: ${observations.length} runs, ${setupErrors} setup errors, ${failVerdicts} FAIL verdicts.`)
    console.log(`Wrote ${join(outDir, 'report.md')}, report.json, manifest.json, raw evidence and observations.`)
  }
  return { exitCode: setupErrors > 0 ? 1 : 0, manifest, scored, observations }
}

export async function main(argv = process.argv.slice(2)) {
  if (argv.length === 0) { console.log(usage()); return 0 }
  let opts
  try { opts = parseArgs(argv) } catch (e) { console.error(`runner: ${e.message}\n\n${usage()}`); return 2 }
  switch (opts.mode) {
    case 'help': console.log(usage()); return 0
    case 'list': console.log(formatProbeTable(loadProbes())); return 0
    case 'dry-run': return runDryRun(opts).exitCode
    case 'fixture': return runFixtureCheck(opts).exitCode
    case 'real': return (await runReal(opts)).exitCode
    default: console.error(`runner: unknown mode\n\n${usage()}`); return 2
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then(code => process.exit(code)).catch(error => {
    console.error(error && error.stack ? error.stack : String(error))
    process.exit(2)
  })
}
