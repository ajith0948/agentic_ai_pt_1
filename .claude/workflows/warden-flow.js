export const meta = {
  name: 'warden-flow',
  description: 'Run one or two WARDEN tasks with Sonnet managers and Haiku workers, with a hard cap on agents',
  whenToUse: 'Only through the dynamic-flow skill, after the user has said to start',
  phases: [
    { title: 'Plan', detail: 'Sonnet manager splits a team task into at most 3 work orders' },
    { title: 'Build', detail: 'Haiku workers carry out the orders, or one agent does a solo task' },
    { title: 'Check', detail: 'Sonnet manager fixes small faults and runs the Done-when check' },
  ],
}

// args: { tasks: [{ id, size, files, note?, brief? }] }
//   id     a TASKS.md id such as "V0.1", or any short name when `brief` describes the job
//   size   "solo-haiku" | "solo-sonnet" | "team"
//   files  every file the task may create or change
const MAX_TASKS = 2
const MIN_TOKENS_LEFT = 40000
const SIZES = ['solo-haiku', 'solo-sonnet', 'team']
const EFFORT = 'medium'

const norm = f => String(f).trim().replace(/\\/g, '/').replace(/^\.\//, '')
const overlap = (a, b) => a.filter(f => b.includes(f))

const input = args && Array.isArray(args.tasks) ? args.tasks : []
if (input.length < 1 || input.length > MAX_TASKS) {
  throw new Error(`warden-flow needs 1 to ${MAX_TASKS} tasks in args.tasks, got ${input.length}`)
}
const tasks = input.map(t => {
  if (!t.id || !SIZES.includes(t.size)) throw new Error(`task needs an id and a size from ${SIZES.join(', ')}`)
  if (/^G\d/.test(t.id)) throw new Error(`${t.id} is a gate: the director reviews gates, agents do not`)
  if (!/^V\d+\.\d+$/.test(t.id) && !t.brief) throw new Error(`${t.id} is not a TASKS.md id, so it needs a brief`)
  if (!Array.isArray(t.files) || !t.files.length) throw new Error(`${t.id} needs its list of files`)
  return { ...t, files: t.files.map(norm) }
})
if (tasks.length === 2) {
  const shared = overlap(tasks[0].files, tasks[1].files)
  if (tasks[0].id === tasks[1].id || shared.length) {
    throw new Error(`run these tasks one after the other, they share: ${shared.join(', ') || tasks[0].id}`)
  }
}
const MAX_WORKERS = tasks.length === 2 ? 2 : 3

const PLAN = {
  type: 'object',
  additionalProperties: false,
  required: ['ready', 'blocker', 'orders'],
  properties: {
    ready: { type: 'boolean' },
    blocker: { type: 'string', description: 'Why work cannot start. Empty when ready.' },
    orders: {
      type: 'array',
      maxItems: MAX_WORKERS,
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['title', 'model', 'wave', 'files', 'instructions', 'check'],
        properties: {
          title: { type: 'string' },
          model: { type: 'string', enum: ['haiku', 'sonnet'] },
          wave: { type: 'integer', minimum: 1, maximum: 3, description: 'Orders in wave 2 start after wave 1' },
          files: { type: 'array', minItems: 1, items: { type: 'string' } },
          instructions: { type: 'string', description: 'Everything the worker needs. It has no other context.' },
          check: { type: 'string', description: 'One command that proves this order is done' },
        },
      },
    },
  },
}

const REPORT = {
  type: 'object',
  additionalProperties: false,
  required: ['done', 'files_changed', 'check_output', 'problems'],
  properties: {
    done: { type: 'boolean', description: 'True only if the check was run and passed' },
    files_changed: { type: 'array', items: { type: 'string' } },
    check_output: { type: 'string', description: 'The command and its last lines, under 600 characters' },
    problems: { type: 'string', description: 'What is not done, or a decision the director must make. Empty if none.' },
  },
}

const source = t =>
  t.brief
    ? `Job "${t.id}": ${t.brief}`
    : `Task ${t.id}. Its section in TASKS.md starts with "### [ ] ${t.id} ". It is the specification.`
const scope = t =>
  `Files you may create or change:\n${t.files.map(f => `- ${f}`).join('\n')}` +
  (t.note ? `\n\nFrom the director: ${t.note}` : '')

const outOfTokens = () => Boolean(budget.total) && budget.remaining() < MIN_TOKENS_LEFT

const result = (t, status, r) => {
  const changed = ((r && r.files_changed) || []).map(norm)
  return {
    id: t.id,
    status, // passed | needs_director | stopped
    files_changed: changed,
    // Agents may report absolute paths, so match on the end of the path too.
    outside_scope: changed.filter(f => !t.files.some(x => f === x || f.endsWith('/' + x))),
    check_output: (r && r.check_output) || '',
    problems: (r && r.problems) || '',
  }
}
const finish = (t, r) =>
  r
    ? result(t, r.done && !r.problems ? 'passed' : 'needs_director', r)
    : result(t, 'needs_director', { problems: 'The agent stopped without a report. Check the working tree.' })

// Orders run in wave order. Two orders that share a file never run at the same time.
const batches = orders => {
  const out = []
  for (const o of [...orders].sort((a, b) => a.wave - b.wave)) {
    const last = out[out.length - 1]
    const joins = last && last[0].wave === o.wave && !last.some(p => overlap(p.files, o.files).length)
    if (joins) last.push(o)
    else out.push([o])
  }
  return out
}

async function solo(t) {
  const haiku = t.size === 'solo-haiku'
  const r = await agent(`Build this alone, then run its "Done when" check.\n\n${source(t)}\n\n${scope(t)}`, {
    label: `${t.id} build`,
    phase: 'Build',
    agentType: haiku ? 'warden-worker' : 'warden-manager',
    model: haiku ? 'haiku' : 'sonnet',
    effort: EFFORT,
    schema: REPORT,
  })
  return finish(t, r)
}

async function team(t) {
  const manager = { agentType: 'warden-manager', model: 'sonnet', effort: EFFORT }
  const plan = await agent(
    `Plan this task. Change nothing. Return at most ${MAX_WORKERS} work orders.\n\n${source(t)}\n\n${scope(t)}`,
    { ...manager, label: `${t.id} plan`, phase: 'Plan', schema: PLAN },
  )
  if (!plan) return result(t, 'needs_director', { problems: 'The manager returned no plan.' })
  if (!plan.ready || !plan.orders.length) {
    return result(t, 'needs_director', { problems: plan.blocker || 'The plan has no orders.' })
  }

  const orders = plan.orders.slice(0, MAX_WORKERS).map(o => ({ ...o, files: o.files.map(norm) }))
  const stray = orders.flatMap(o => o.files).filter(f => !t.files.includes(f))
  if (stray.length) {
    return result(t, 'needs_director', { problems: `The plan needs files outside the task: ${stray.join(', ')}` })
  }

  const reports = []
  let changed = []
  let halted = false
  for (const batch of batches(orders)) {
    if (halted || outOfTokens()) {
      halted = true
      batch.forEach(o => reports.push(`${o.title}: NOT STARTED`))
      continue
    }
    const done = await parallel(
      batch.map(o => () =>
        agent(
          `Work order: ${o.title}\n\nFiles:\n${o.files.map(f => `- ${f}`).join('\n')}\n\n${o.instructions}\n\nCheck: ${o.check}`,
          {
            label: `${t.id} ${o.title}`,
            phase: 'Build',
            agentType: 'warden-worker',
            model: o.model,
            effort: EFFORT,
            schema: REPORT,
          },
        ),
      ),
    )
    done.forEach((r, i) => {
      if (r) changed = changed.concat(r.files_changed)
      if (!r || !r.done) halted = true
      reports.push(
        `${batch[i].title}: ` +
          (r ? `${r.done ? 'done' : 'NOT DONE'}. ${r.check_output} ${r.problems}`.trim() : 'NO REPORT, inspect its files'),
      )
    })
  }
  if (outOfTokens()) {
    log(`${t.id}: stopped before the check, the token target is nearly used`)
    return result(t, 'stopped', { files_changed: changed, problems: `Not checked. ${reports.join(' | ')}` })
  }

  const r = await agent(
    `Check this task and finish it. Compare the changed files with the specification, fix small faults, complete any ` +
      `order that was not done if it is small, then run the "Done when" check. List every file the task changed.\n\n` +
      `${source(t)}\n\n${scope(t)}\n\nWorker reports:\n${reports.map(x => `- ${x}`).join('\n')}`,
    { ...manager, label: `${t.id} check`, phase: 'Check', schema: REPORT },
  )
  return finish(t, r)
}

const results = await parallel(tasks.map(t => () => (t.size === 'team' ? team(t) : solo(t))))
return results.map((r, i) => r || result(tasks[i], 'needs_director', { problems: 'The run failed. Check the working tree.' }))
