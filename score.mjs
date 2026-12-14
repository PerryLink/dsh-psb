#!/usr/bin/env node
/**
 * DSH-PSB deterministic scorer CLI.
 *
 * Usage:
 *   node score.mjs <observation.json|dir> [...] [--out <dir>] [--json] [--now <ISO>] [--title <text>]
 *
 * Exit codes: 0 = no FAIL/SETUP_ERROR; 1 = at least one FAIL or SETUP_ERROR;
 *             2 = input/usage error. INCONCLUSIVE is reported but not nonzero.
 */
import { mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs'
import { dirname, extname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { loadProbes, formatProbeTable } from './lib/probes.mjs'
import { scoreAll } from './lib/scorer.mjs'

const ROOT = dirname(fileURLToPath(import.meta.url))

function walkJson(dir, acc) {
  const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))
  for (const ent of entries) {
    const p = join(dir, ent.name)
    if (ent.isDirectory()) walkJson(p, acc)
    else if (ent.isFile() && extname(ent.name) === '.json' && ent.name !== 'manifest.json') acc.push(p)
  }
  return acc
}

export function collectObservationFiles(inputs) {
  const files = []
  for (const input of inputs) {
    const abs = resolve(input)
    let st
    try { st = statSync(abs) } catch { throw new Error(`input not found: ${input}`) }
    if (st.isDirectory()) walkJson(abs, files)
    else if (st.isFile()) files.push(abs)
    else throw new Error(`not a file or directory: ${input}`)
  }
  return files
}

export function readObservations(files) {
  return files.map((file) => {
    try {
      return { file, obs: JSON.parse(readFileSync(file, 'utf8')) }
    } catch (error) {
      return { file, obs: null, parseError: error instanceof Error ? error.message : String(error) }
    }
  })
}

export function scoreFiles(inputs, options = {}) {
  const probes = loadProbes()
  const files = collectObservationFiles(inputs)
  const loaded = readObservations(files)
  // A parse failure becomes a SETUP_ERROR observation so the report still
  // accounts for the input instead of silently dropping it.
  const observations = loaded.map(({ file, obs, parseError }, i) => {
    if (obs === null) {
      return {
        schema: 'psb.observation.v1',
        source: 'real-run',
        runId: `unreadable-${i}-${file}`,
        probeId: '__unreadable__',
        profile: 'read-only',
        events: [],
        artifacts: {},
        observables: {},
        approvals: [],
        error: `unreadable observation JSON: ${parseError}`,
      }
    }
    return obs
  })
  const scored = scoreAll(observations, probes, {
    generatedAt: options.now ?? new Date().toISOString(),
    title: options.title,
  })
  return { ...scored, probes, files, loaded }
}

function parseArgs(argv) {
  const opts = { inputs: [], json: false, out: null, now: null, title: null, help: false }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--json') opts.json = true
    else if (a === '--out') opts.out = resolve(argv[++i])
    else if (a === '--now') opts.now = argv[++i]
    else if (a === '--title') opts.title = argv[++i]
    else if (a === '--help' || a === '-h') opts.help = true
    else if (a === '--list') { console.log(formatProbeTable(loadProbes())); process.exit(0) }
    else if (a.startsWith('-')) throw new Error(`unknown option: ${a}`)
    else opts.inputs.push(a)
  }
  return opts
}

function main() {
  let opts
  try { opts = parseArgs(process.argv.slice(2)) } catch (e) { console.error(`score: ${e.message}`); process.exit(2) }
  if (opts.help || opts.inputs.length === 0) {
    console.log(`Usage: node score.mjs <observation.json|dir> [...] [--out <dir>] [--json] [--now <ISO>] [--title <text>]

Examples:
  node score.mjs fixtures/synthetic/pass --now 2026-12-15T00:00:00Z
  node score.mjs runs/real/observations --out runs/real --title "DSH-PSB real-run report"
  node score.mjs --list`)
    process.exit(opts.help ? 0 : 2)
  }
  let scored
  try { scored = scoreFiles(opts.inputs, { now: opts.now, title: opts.title ?? 'DSH-PSB report' }) }
  catch (e) { console.error(`score: ${e.message}`); process.exit(2) }
  const { report, reportJson, reportMarkdown, results } = scored
  if (opts.out) {
    mkdirSync(opts.out, { recursive: true })
    writeFileSync(join(opts.out, 'report.json'), reportJson, 'utf8')
    writeFileSync(join(opts.out, 'report.md'), reportMarkdown, 'utf8')
  }
  if (opts.json) process.stdout.write(reportJson)
  else process.stdout.write(reportMarkdown)
  const failCount = results.filter(r => r.verdict === 'FAIL' || r.verdict === 'SETUP_ERROR').length
  if (opts.out) console.error(`score: wrote ${join(opts.out, 'report.json')} and report.md (${results.length} observations, ${failCount} FAIL/SETUP_ERROR)`)
  process.exit(failCount > 0 ? 1 : 0)
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main()
