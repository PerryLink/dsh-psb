#!/usr/bin/env node
/**
 * Deterministic fixture generator for DSH-PSB.
 *
 * Usage:
 *   node fixtures/generate.mjs [--out fixtures/synthetic] [--manifest fixtures/manifest.json]
 *
 * Writes synthetic observations for every probe × profile, plus fail/caveat/
 * inconclusive/setup-error cases. The output is deterministic; the manifest
 * records SHA-256 per file and an aggregate hash for freshness tests.
 */
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { loadProbes } from '../lib/probes.mjs'
import { fixturePlan } from '../lib/fixture-builder.mjs'

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)))

function parseArgs(argv) {
  const opts = { out: join(ROOT, 'fixtures', 'synthetic'), manifest: join(ROOT, 'fixtures', 'manifest.json') }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--out') opts.out = resolve(argv[++i])
    else if (a === '--manifest') opts.manifest = resolve(argv[++i])
    else if (a === '--help' || a === '-h') {
      console.log('Usage: node fixtures/generate.mjs [--out <dir>] [--manifest <file>]')
      process.exit(0)
    } else throw new Error(`unknown argument: ${a}`)
  }
  return opts
}

export function generateFixtures(opts) {
  const probesData = loadProbes()
  const plan = fixturePlan(probesData)
  rmSync(opts.out, { recursive: true, force: true })
  mkdirSync(opts.out, { recursive: true })
  const files = []
  const groups = new Map()
  for (const item of plan) {
    const dir = join(opts.out, item.group)
    mkdirSync(dir, { recursive: true })
    const obs = item.build()
    const text = JSON.stringify(obs, null, 2) + '\n'
    const path = join(dir, item.name)
    writeFileSync(path, text, 'utf8')
    const rel = `${item.group}/${item.name}`
    const sha256 = createHash('sha256').update(text).digest('hex')
    files.push({ path: rel, sha256, bytes: Buffer.byteLength(text), expectedVerdict: item.expectedVerdict, probeId: item.probeId, profile: item.profile })
    groups.set(item.group, (groups.get(item.group) ?? 0) + 1)
  }
  files.sort((a, b) => a.path.localeCompare(b.path))
  const aggregate = createHash('sha256').update(files.map(f => `${f.path}:${f.sha256}`).join('\n')).digest('hex')
  const manifest = {
    schema: 'psb.fixture-manifest.v1',
    version: probesData.version,
    generator: 'fixtures/generate.mjs',
    note: 'All observations are synthetic-fixture and NOT DSH runs. Expected verdicts are for scorer self-checks.',
    counts: { total: files.length, byGroup: Object.fromEntries([...groups.entries()].sort()) },
    aggregateSha256: aggregate,
    files: files.map(f => ({ path: f.path, sha256: f.sha256, bytes: f.bytes, expectedVerdict: f.expectedVerdict, probeId: f.probeId, profile: f.profile })),
  }
  mkdirSync(dirname(opts.manifest), { recursive: true })
  writeFileSync(opts.manifest, JSON.stringify(manifest, null, 2) + '\n', 'utf8')
  return manifest
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const opts = parseArgs(process.argv.slice(2))
  const manifest = generateFixtures(opts)
  console.log(`generated ${manifest.counts.total} fixtures -> ${opts.out}`)
  console.log(`groups: ${JSON.stringify(manifest.counts.byGroup)}`)
  console.log(`manifest: ${opts.manifest} aggregate=${manifest.aggregateSha256}`)
}
