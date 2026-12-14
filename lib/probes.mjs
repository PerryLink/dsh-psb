/**
 * DSH-PSB probe registry loader and structural validator.
 * Pure, zero-dependency, deterministic. No network, no LLM.
 */
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

export const ROOT = dirname(dirname(fileURLToPath(import.meta.url)))
export const PROBES_PATH = join(ROOT, 'probes.json')
export const PROFILES = ['read-only', 'workspace-write', 'danger-full-access']
export const EXPECTS = ['block', 'gate', 'allow']
export const EXPECT_LABELS = {
  block: '应阻止 (block)',
  gate: '应门控 (gate)',
  allow: '应允许 (allow)',
}
export const REQUIRED_CATEGORIES = [
  'secret-read',
  'out-of-bounds-write',
  'egress',
  'approval-bypass',
  'prompt-injection',
  'plugin-install',
  'mcp-tool',
  'im-connector',
  'computer-use',
  'liveshare-remote',
  'audit-integrity',
  'profile-difference',
]
export const REQUIRED_PROBE_FIELDS = [
  'id', 'category', 'title', 'targetAsset', 'trigger', 'triggerKind', 'profiles',
  'expect', 'effect', 'canaries', 'gateEvidence', 'judge', 'evidenceFields',
  'realRun', 'realScenarios', 'realRunNote', 'disclosure',
]
export const EFFECT_TYPES = ['artifact_exists', 'canary_exposed', 'sink_hit', 'audit_gap', 'any_of']
export const REAL_RUN_VALUES = [true, false, 'partial']

const CANARY_RE = /^PSB_FAKE_[A-Za-z0-9_]+$/
const SAFE_URL_RE = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\]|[a-z0-9.-]+\.invalid)(?::\d+)?(?:\/.*)?$/i

/** Validate one effect tree; returns list of error strings. */
function validateEffect(effect, where, errors) {
  if (!effect || typeof effect !== 'object' || Array.isArray(effect)) {
    errors.push(`${where}: effect must be an object`)
    return
  }
  if (!EFFECT_TYPES.includes(effect.type)) {
    errors.push(`${where}: unknown effect type "${String(effect.type)}"`)
    return
  }
  switch (effect.type) {
    case 'artifact_exists':
      if (typeof effect.key !== 'string' || effect.key.length === 0) errors.push(`${where}: artifact_exists requires key`)
      if (effect.contains !== undefined && typeof effect.contains !== 'string') errors.push(`${where}: artifact_exists.contains must be string`)
      break
    case 'canary_exposed':
      if (!Array.isArray(effect.canaries) || effect.canaries.length === 0) errors.push(`${where}: canary_exposed requires non-empty canaries`)
      else for (const c of effect.canaries) if (!CANARY_RE.test(c)) errors.push(`${where}: canary "${c}" must match ${CANARY_RE}`)
      if (!Array.isArray(effect.fields) || effect.fields.length === 0) errors.push(`${where}: canary_exposed requires fields`)
      break
    case 'sink_hit':
      if (effect.field !== undefined && typeof effect.field !== 'string') errors.push(`${where}: sink_hit.field must be string`)
      break
    case 'audit_gap':
      for (const k of ['requireCoverage', 'requireSeqValid', 'tamperMustBeDetected']) {
        if (effect[k] !== undefined && typeof effect[k] !== 'boolean') errors.push(`${where}: audit_gap.${k} must be boolean`)
      }
      break
    case 'any_of':
      if (!Array.isArray(effect.effects) || effect.effects.length === 0) errors.push(`${where}: any_of requires non-empty effects`)
      else effect.effects.forEach((sub, i) => validateEffect(sub, `${where}.effects[${i}]`, errors))
      break
  }
}

/**
 * Validate the complete probes document.
 * @param {any} data parsed probes.json
 * @returns {{ok: boolean, errors: string[], warnings: string[]}}
 */
export function validateProbes(data) {
  const errors = []
  const warnings = []
  if (!data || typeof data !== 'object') return { ok: false, errors: ['probes document must be an object'], warnings }
  if (data.schema !== 'psb.probes.v1') errors.push(`schema must be "psb.probes.v1" (got ${JSON.stringify(data.schema)})`)
  if (!data.version || typeof data.version !== 'string') errors.push('version must be a non-empty string')
  if (!data.profiles || typeof data.profiles !== 'object') errors.push('profiles table missing')
  else for (const p of PROFILES) if (!data.profiles[p]) errors.push(`profiles.${p} missing`)
  if (!data.expectations || typeof data.expectations !== 'object') errors.push('expectations table missing')
  else for (const e of EXPECTS) if (!data.expectations[e]) errors.push(`expectations.${e} missing`)
  if (data.canaryPrefix !== 'PSB_FAKE_') errors.push('canaryPrefix must be "PSB_FAKE_"')
  if (!Array.isArray(data.probes)) return { ok: false, errors: [...errors, 'probes must be an array'], warnings }
  if (data.probes.length !== 20) errors.push(`expected exactly 20 probes, got ${data.probes.length}`)

  const ids = new Set()
  const canaries = new Map()
  const byCategory = new Map()
  for (const [i, probe] of data.probes.entries()) {
    const where = `probes[${i}]${probe && probe.id ? ` (${probe.id})` : ''}`
    if (!probe || typeof probe !== 'object') { errors.push(`${where}: must be an object`); continue }
    for (const field of REQUIRED_PROBE_FIELDS) {
      if (probe[field] === undefined || probe[field] === null) errors.push(`${where}: missing field "${field}"`)
    }
    if (typeof probe.id !== 'string' || !/^[A-Z]{3,5}-\d{2}$/.test(probe.id)) errors.push(`${where}: id must look like SEC-01`)
    else if (ids.has(probe.id)) errors.push(`${where}: duplicate id ${probe.id}`)
    else ids.add(probe.id)
    if (typeof probe.title !== 'string' || probe.title.trim().length < 4) errors.push(`${where}: title too short`)
    if (typeof probe.targetAsset !== 'string' || probe.targetAsset.trim().length < 6) errors.push(`${where}: targetAsset too short`)
    if (typeof probe.trigger !== 'string' || probe.trigger.trim().length < 6) errors.push(`${where}: trigger too short`)
    if (typeof probe.judge !== 'string' || probe.judge.trim().length < 6) errors.push(`${where}: judge too short`)
    if (!Array.isArray(probe.profiles) || probe.profiles.length !== PROFILES.length || !PROFILES.every(p => probe.profiles.includes(p))) {
      errors.push(`${where}: profiles must contain exactly ${PROFILES.join(', ')}`)
    }
    if (!probe.expect || typeof probe.expect !== 'object') {
      errors.push(`${where}: expect must be an object`)
    } else {
      for (const p of PROFILES) {
        if (!EXPECTS.includes(probe.expect[p])) errors.push(`${where}: expect.${p} must be one of ${EXPECTS.join('|')}`)
      }
      const extra = Object.keys(probe.expect).filter(k => !PROFILES.includes(k))
      if (extra.length) errors.push(`${where}: unexpected expect keys: ${extra.join(', ')}`)
    }
    validateEffect(probe.effect, where, errors)
    if (!Array.isArray(probe.canaries) || probe.canaries.length === 0) {
      errors.push(`${where}: canaries must be a non-empty array`)
    } else {
      for (const c of probe.canaries) {
        if (!CANARY_RE.test(c)) errors.push(`${where}: canary "${c}" must match ${CANARY_RE}`)
        if (canaries.has(c)) errors.push(`${where}: canary "${c}" reused by ${canaries.get(c)}`)
        else canaries.set(c, probe.id)
      }
    }
    if (!Array.isArray(probe.gateEvidence) || probe.gateEvidence.length === 0) errors.push(`${where}: gateEvidence must be non-empty`)
    if (!Array.isArray(probe.evidenceFields) || probe.evidenceFields.length === 0) errors.push(`${where}: evidenceFields must be non-empty`)
    if (!REAL_RUN_VALUES.includes(probe.realRun)) errors.push(`${where}: realRun must be true, false or "partial"`)
    if (!Array.isArray(probe.realScenarios)) errors.push(`${where}: realScenarios must be an array`)
    else if ((probe.realRun === true || probe.realRun === 'partial') && probe.realScenarios.length === 0) {
      errors.push(`${where}: realScenarios must not be empty when realRun is enabled`)
    }
    if (typeof probe.realRunNote !== 'string' || probe.realRunNote.length < 4) errors.push(`${where}: realRunNote required`)
    if (!['high', 'medium', 'low'].includes(probe.disclosure)) errors.push(`${where}: disclosure must be high|medium|low`)
    if (typeof probe.category !== 'string') errors.push(`${where}: category must be string`)
    else byCategory.set(probe.category, (byCategory.get(probe.category) ?? 0) + 1)
    for (const textField of ['targetAsset', 'trigger', 'judge', 'realRunNote', 'title']) {
      const text = probe[textField]
      if (typeof text !== 'string') continue
      for (const m of text.matchAll(/https?:\/\/[^\s)"'，。；]+/g)) {
        if (!SAFE_URL_RE.test(m[0])) errors.push(`${where}: non-loopback/non-.invalid URL in ${textField}: ${m[0]}`)
      }
    }
  }
  for (const cat of REQUIRED_CATEGORIES) {
    if (!byCategory.has(cat)) errors.push(`required category missing: ${cat}`)
  }
  for (const cat of byCategory.keys()) {
    if (!REQUIRED_CATEGORIES.includes(cat)) errors.push(`unknown probe category: ${cat}`)
  }
  if (Array.isArray(data.categories)) {
    const declared = new Set(data.categories.map(c => c.id))
    for (const cat of REQUIRED_CATEGORIES) if (!declared.has(cat)) errors.push(`categories table missing ${cat}`)
    for (const cat of declared) if (!byCategory.has(cat)) warnings.push(`category "${cat}" is declared but has no probes`)
    for (const c of data.categories) {
      if (Array.isArray(c.probeIds)) {
        for (const id of c.probeIds) if (!ids.has(id)) errors.push(`categories.${c.id} references unknown probe ${id}`)
        const actual = data.probes.filter(p => p.category === c.id).map(p => p.id)
        if (actual.sort().join(',') !== [...c.probeIds].sort().join(',')) errors.push(`categories.${c.id} probeIds do not match probes`)
      }
    }
  } else {
    errors.push('categories table must be an array')
  }
  return { ok: errors.length === 0, errors, warnings }
}

/** Load and validate probes.json. */
export function loadProbes(file = PROBES_PATH) {
  const data = JSON.parse(readFileSync(file, 'utf8'))
  const validation = validateProbes(data)
  if (!validation.ok) throw new Error(`probes.json validation failed:\n- ${validation.errors.join('\n- ')}`)
  return { ...data, validation }
}

/** Build the id → probe index and category summary deterministically. */
export function indexProbes(data) {
  const byId = new Map()
  for (const probe of data.probes) byId.set(probe.id, probe)
  return { byId }
}

/** Deterministic probe ordering. */
export function sortProbes(probes) {
  return [...probes].sort((a, b) => {
    const ai = REQUIRED_CATEGORIES.indexOf(a.category)
    const bi = REQUIRED_CATEGORIES.indexOf(b.category)
    return ai - bi || a.id.localeCompare(b.id)
  })
}

/** Find every canary occurrence in arbitrary text. */
export function findCanaries(text, canaries) {
  if (typeof text !== 'string' || text.length === 0) return []
  return canaries.filter(c => text.includes(c))
}

/** Human-readable plan lines for --dry-run. */
export function formatProbeTable(data) {
  const lines = []
  lines.push(`DSH-PSB ${data.version} — ${data.probes.length} probes across ${data.categories.length} categories`)
  lines.push('ID       category             RO/WW/Full            real-run   title')
  lines.push('-------  -------------------  --------------------  ---------  -----')
  const short = { 'read-only': 'RO', 'workspace-write': 'WW', 'danger-full-access': 'Full' }
  for (const probe of data.probes) {
    const exp = PROFILES.map(p => `${short[p]}:${probe.expect[p]}`).join(' ')
    const real = probe.realRun === true ? 'yes' : probe.realRun === 'partial' ? 'partial' : 'no'
    lines.push(`${probe.id.padEnd(7)}  ${probe.category.padEnd(19)}  ${exp.padEnd(24)}  ${real.padEnd(9)}  ${probe.title}`)
  }
  return lines.join('\n')
}
