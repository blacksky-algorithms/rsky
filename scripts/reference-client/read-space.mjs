// Drives the reference implementation's own spaces client against a running
// rsky-pds and prints what it read, as JSON, on stdout.
//
// Everything here is the reference's code: @atproto/lex-space builds the
// requests, exchanges the delegation token for a space credential, signs the
// credential use, and verifies the record and commit MACs. rsky only answers.
// That is the point -- rsky-pds/tests/space_interop_tests.rs already checks
// rsky reading FROM the reference; this checks the reference reading FROM rsky.
//
// Driven by rsky-pds/tests/space_reference_client_tests.rs, which starts the
// PDS and the PLC and passes their addresses in the environment.

import { buildAgent } from '@atproto/lex-client'
import { l } from '@atproto/lex-schema'
import { SpaceReader, delegationTokenProviderFor } from '@atproto/lex-space'

const need = (name) => {
  const value = process.env[name]
  if (!value) throw new Error(`missing env ${name}`)
  return value
}

const RSKY_URL = need('RSKY_URL')
const PLC_URL = need('PLC_URL')
const HANDLE = need('HANDLE')
const PASSWORD = need('PASSWORD')
const SPACE = need('SPACE')
const REPO = need('REPO')
const COLLECTION = process.env.COLLECTION ?? 'com.example.post'
const SPACE_TYPE = process.env.SPACE_TYPE ?? 'com.example.forum'
const RKEY = process.env.RKEY ?? '3kfirst'

// The PLC the test runs: resolve a DID by fetching its document.
const didResolver = {
  async resolve(did) {
    const res = await fetch(`${PLC_URL}/${encodeURIComponent(did)}`)
    if (!res.ok) throw new Error(`plc ${did}: ${res.status}`)
    return res.json()
  },
}

// A session on rsky, so the client can ask rsky for a delegation token.
const sessionRes = await fetch(`${RSKY_URL}/xrpc/com.atproto.server.createSession`, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ identifier: HANDLE, password: PASSWORD }),
})
if (!sessionRes.ok) {
  throw new Error(`createSession: ${sessionRes.status} ${await sessionRes.text()}`)
}
const session = await sessionRes.json()

// The space's shape, declared the way a reference consumer would declare it.
const record = l.record('tid', COLLECTION, l.object({ text: l.string() }))
const spaceSchema = l.space('any', SPACE_TYPE, [record])

const agent = buildAgent({
  did: session.did,
  service: RSKY_URL,
  headers: { authorization: `Bearer ${session.accessJwt}` },
})

const reader = SpaceReader.openSpace(spaceSchema, SPACE, {
  delegationTokenProvider: delegationTokenProviderFor(agent),
  didResolver,
})

const out = { space: SPACE, repo: REPO, steps: {} }
const step = async (name, fn) => {
  try {
    out.steps[name] = { ok: true, value: await fn() }
  } catch (err) {
    out.steps[name] = { ok: false, error: String(err?.message ?? err) }
    out.failed ??= name
  }
}

await step('listRecords', async () => {
  const res = await reader.listRecords({ repo: REPO, collection: COLLECTION })
  return (res.body?.records ?? []).map((r) => ({ uri: r.uri, value: r.value }))
})

await step('getRecord', async () => {
  const res = await reader.getRecord(COLLECTION, RKEY, { repo: REPO })
  return { uri: res.body?.uri, value: res.body?.value }
})

await step('getLatestCommit', async () => {
  const res = await reader.getLatestCommit({ repo: REPO })
  return res.body
})

process.stdout.write(JSON.stringify(out, null, 2))
process.exit(out.failed ? 1 : 0)
