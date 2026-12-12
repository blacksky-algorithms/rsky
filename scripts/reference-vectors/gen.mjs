// Writes the reference STAR vectors read by rsky-space/tests/reference_vectors.rs.
// See README.md. Deterministic: no clocks, no randomness, fixed DIDs and keys.
import { writeFile, mkdir } from 'node:fs/promises'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { CID } from 'multiformats/cid'
import { Secp256k1Keypair } from '@atproto/crypto'
import {
  createSpaceCredential,
  SPACE_CREDENTIAL_TYP,
  writeSpaceMetaStar,
  writeRepoStar,
  serializeRecord,
  SPACE_META_VERSION,
  COMMIT_VERSION,
} from '@atproto/space'

const HERE = dirname(fileURLToPath(import.meta.url))
const OUT = join(HERE, '..', '..', 'rsky-space', 'tests', 'fixtures', 'reference-0.1.1')

const AUTHORITY = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa'
const ALICE = 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb'
const BOB = 'did:plc:cccccccccccccccccccccccc'
const SPACE = `at:space/${AUTHORITY}/com.example.forum/general`
const POLICY = { $type: 'com.atproto.memberspace.policy', publicRead: false, publicWrite: false }

const collect = async (gen) => {
  const chunks = []
  for await (const c of gen) chunks.push(c)
  return Buffer.concat(chunks)
}

const member = (did, write) => ({
  key: `com.atproto.memberspace.member/${did}`,
  value: { $type: 'com.atproto.memberspace.member', read: true, write },
})
const writer = (did, n) => ({
  did,
  repoRev: `3mwdj0000000${n}`,
  data: new Uint8Array(32).fill(n),
  spaceRev: `3mwdk0000000${n}`,
})

const vectors = []

// 1. A populated meta archive. The entries are deliberately supplied out of
//    order, so the file also records that the writer puts each section in key
//    order. `policy` sorts after `com.atproto.*` yet leads, because the
//    sections are ordered, not the body as a whole.
vectors.push({
  file: 'space-meta.star',
  holds:
    'policy, two memberspace members and two writers, each section in key order; ' +
    'supplied to the writer out of order',
  keys: [
    'policy',
    `com.atproto.memberspace.member/${ALICE}`,
    `com.atproto.memberspace.member/${BOB}`,
    `writer/${ALICE}`,
    `writer/${BOB}`,
  ],
  bytes: await collect(
    writeSpaceMetaStar({
      space: SPACE,
      policy: POLICY,
      policyState: [member(BOB, false), member(ALICE, true)],
      writers: [writer(BOB, 2), writer(ALICE, 1)],
    }),
  ),
})

// 2. The empty case: a policy and nothing else. Pins that the two trailing
//    sections may be absent and that the archive still ends properly.
vectors.push({
  file: 'space-meta-policy-only.star',
  holds: 'a policy with no policy state and no writers',
  keys: ['policy'],
  bytes: await collect(
    writeSpaceMetaStar({ space: SPACE, policy: POLICY, policyState: [], writers: [] }),
  ),
})

// 3. A repo archive: the other profile, one ordered run of record paths over
//    the whole body (no sections). Unlike writeSpaceMetaStar, which puts each
//    section into key order itself, writeRepoStar requires the records already
//    in order and throws `records out of order` otherwise, so they are given
//    in order here.
// 3kc carries a blob ref, whose `ref` is a CID link: DAG-CBOR tag 42, which
// is how every image and link in a record is stored. A reader that does not
// decode it cannot read any repo holding one.
const blobCid = CID.parse('bafkreibme22gw2h7y2h7tg2fhqotaqjucnbc24deqo72b6mkl2egezxhvy')
const records = await Promise.all([
  serializeRecord('com.example.post', '3ka', { $type: 'com.example.post', text: 'first' }),
  serializeRecord('com.example.post', '3kb', { $type: 'com.example.post', text: 'second' }),
  serializeRecord('com.example.post', '3kc', {
    $type: 'com.example.post',
    text: 'with an image',
    image: { $type: 'blob', ref: blobCid, mimeType: 'image/jpeg', size: 12345 },
  }),
])
vectors.push({
  file: 'repo.star',
  holds:
    'three records in one collection, in key order (the repo writer requires it); ' +
    '3kc carries a blob ref, so its value holds a CID link (DAG-CBOR tag 42)',
  keys: ['com.example.post/3ka', 'com.example.post/3kb', 'com.example.post/3kc'],
  bytes: await collect(
    writeRepoStar(
      {
        ver: COMMIT_VERSION,
        repo: ALICE,
        space: SPACE,
        rev: '3mwcj3b6uak2f',
        data: new Uint8Array(32).fill(7),
      },
      records,
    ),
  ),
})

// 4. A space credential the reference minted. Its header is what a reference
//    host checks before anything else — `verifySpaceToken` refuses a `kid`
//    that is not `#atproto` outright — so the header alone pins what a
//    credential rsky issues has to look like. The signature is over a fixed
//    key, but the key is random per run, so only the header is compared.
const authorityKey = await Secp256k1Keypair.create({ exportable: true })
const credential = await createSpaceCredential({
  iss: AUTHORITY,
  sub: SPACE,
  keyId: 'did:key:zDnaema1Vz8nAjXKCQWJt7hmHezrs8Kc8Qq67ueiqV6MjXfS7',
  keypair: authorityKey,
})
const credentialHeader = JSON.parse(
  Buffer.from(credential.split('.')[0], 'base64url').toString('utf8'),
)
console.log('credential header:', JSON.stringify(credentialHeader))

await mkdir(OUT, { recursive: true })
const manifest = {
  written_by: { '@atproto/space': '0.1.1', '@atproto/star': '0.1.1' },
  space_meta_version: SPACE_META_VERSION,
  commit_version: COMMIT_VERSION,
  space: SPACE,
  credential_typ: SPACE_CREDENTIAL_TYP,
  credential_header: credentialHeader,
  vectors: {},
}
for (const v of vectors) {
  await writeFile(join(OUT, v.file), v.bytes)
  manifest.vectors[v.file] = { holds: v.holds, keys: v.keys, bytes: v.bytes.length }
  console.log(`${v.file}: ${v.bytes.length} bytes, ${v.keys.length} key(s)`)
}
await writeFile(join(OUT, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n')
console.log('manifest.json written')
