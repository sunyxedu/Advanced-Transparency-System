// Use the original Dat single-writer trie and Hypercore's own receiver/verification.
// In the pinned clone, run: npm install --omit=dev --ignore-scripts --no-audit
// Then: node check_hypertrie_backward.cjs /absolute/path/to/the/clone
'use strict'

const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const { createHash, generateKeyPairSync } = require('node:crypto')
const { mkdtemp, rm } = require('node:fs/promises')
const { tmpdir } = require('node:os')
const path = require('node:path')
const { createRequire } = require('node:module')

const pinned = '37dc7925d6f839b966528f62bdaaa5d2e99acccb'
const upstream = path.resolve(process.argv[2])
const fromUpstream = createRequire(path.join(upstream, 'package.json'))
const Hypertrie = fromUpstream('./index')
const native = fromUpstream('hypercore-crypto')
const wire = fromUpstream('simple-hypercore-protocol/messages')
const messages = fromUpstream('./lib/messages')

function call (object, method, ...args) {
  return new Promise((resolve, reject) => object[method](...args, (err, value) => err ? reject(err) : resolve(value)))
}

function key (bits, n) {
  return Array.from({ length: n }, (_, i) => (bits & (2 ** (n - i - 1))) ? 'b' : 'a').join('/')
}

async function experiment (height) {
  const width = 2 ** height
  const length = 2 ** Math.ceil(Math.log2(width + 2 + (height + 1) * width))
  const root = await mkdtemp(path.join(tmpdir(), 'hypertrie-proof-'))
  const seed = createHash('sha256').update('local test signing key for Hypertrie proof pricing').digest()
  const keyPair = native.keyPair(seed)
  // The receiver consumes real Data messages directly. Select a separate valid
  // X25519 transport key without depending on the old default Noise key factory.
  const x25519 = generateKeyPairSync('x25519')
  const noiseKeyPair = {
    secretKey: x25519.privateKey.export({ type: 'pkcs8', format: 'der' }).subarray(-32),
    publicKey: x25519.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32)
  }
  const options = { extension: false, valueEncoding: 'utf-8', noiseKeyPair }
  const writer = new Hypertrie(path.join(root, 'writer'), keyPair.publicKey, { ...options, secretKey: keyPair.secretKey })
  const reader = new Hypertrie(path.join(root, 'reader'), keyPair.publicKey, { ...options, sparse: true })
  try {
    await Promise.all([call(writer, 'ready'), call(reader, 'ready')])
    for (let i = 0; i < width; i++) await call(writer, 'put', key(i, height), 'initial')
    const zero = key(0, height)
    const filler = key(width / 2, height)
    const marked = []
    for (let j = 0; j <= height; j++) {
      const address = length - 1 - (height - j) * width
      while (writer.version < address) await call(writer, 'put', filler, 'filler')
      const chosen = key(j === 0 ? 0 : 2 ** (j - 1), height)
      const result = await call(writer, 'put', chosen, j === 0 ? 'requested' : 'marked')
      assert.equal(result.seq, address)
      marked.push(address)
    }
    assert.equal(writer.version, length)
    const route = []
    const answer = await call(writer, 'get', zero, { onseq: (i) => route.push(i), extension: false })
    assert.equal(answer.value, 'requested')
    assert.deepEqual(route, marked.reverse())

    const sig = await call(writer.feed, 'signature', length - 1)
    const roots = await call(writer.feed, 'rootHashes', length - 1)
    assert.equal(sig.index, length - 1)
    assert.equal(roots.length, 1)
    const rows = new Map()
    let entryBytes = 0
    let pointerBytes = 0
    let pointers = 0
    let nativeProofWords = 0
    let nativeDataBytes = 0
    let transmittedSignatures = 0
    for (const address of route) {
      const data = await call(writer.feed, 'get', address)
      const node = await call(writer, 'getBySeq', address)
      const count = node.trie.reduce((n, children) => n + children.filter(Boolean).length, 0)
      assert.ok(count >= height)
      rows.set(address, data)
      pointers += count
      entryBytes += data.length
      pointerBytes += messages.Node.decode(data).trieBuffer.length
      const proof = await call(writer.feed, 'proof', address, { tree: reader.feed.tree })
      const packet = wire.Data.encode({ index: address, value: data, nodes: proof.nodes, signature: proof.signature })
      const received = wire.Data.decode(packet)
      nativeDataBytes += packet.length
      nativeProofWords += received.nodes.length
      if (received.signature) transmittedSignatures++
      await call(reader.feed, 'put', received.index, received.value, received)
    }
    assert.equal(reader.version, length)
    assert.equal(await call(reader.feed, 'verify', length - 1, sig.signature), true)
    const receiverRoot = await call(reader.feed, 'rootHashes', length - 1)
    assert.deepEqual(receiverRoot, roots)
    const coldRoute = []
    const cold = await call(reader.checkout(length), 'get', zero, {
      extension: false, wait: false, onseq: (i) => coldRoute.push(i)
    })
    assert.deepEqual(coldRoute, route)
    assert.equal(cold.value, 'requested')
    let compactWords = 0
    async function compact (start, size, selected) {
      const index = 2 * start + size - 1
      if (!selected.length) {
        compactWords++
        return call(writer.feed._storage, 'getNode', index)
      }
      if (size === 1) {
        const data = rows.get(start)
        return { index, size: data.length, hash: native.data(data) }
      }
      const mid = start + size / 2
      const left = await compact(start, size / 2, selected.filter(x => x < mid))
      const right = await compact(mid, size / 2, selected.filter(x => x >= mid))
      return { index, size: left.size + right.size, hash: native.parent(left, right) }
    }
    const rebuilt = await compact(0, length, route)
    assert.equal(rebuilt.index, roots[0].index)
    assert.equal(rebuilt.size, roots[0].size)
    assert.deepEqual(rebuilt.hash, roots[0].hash)
    assert.ok(compactWords >= (height + 1) * height)
    await call(writer, 'put', zero, 'later')
    assert.equal((await call(writer, 'get', zero)).value, 'later')
    assert.equal((await call(writer.checkout(length), 'get', zero)).value, 'requested')
    const oldAfterExtension = await call(writer.feed, 'rootHashes', length - 1)
    assert.deepEqual(oldAfterExtension, roots)
    return { pathComponents: height, distinctKeys: width, signedBlocks: length, route,
      rawEntryBytes: entryBytes, rawTrieBufferBytes: pointerBytes, originalPointerFields: pointers,
      nativeDataMessageBytes: nativeDataBytes, nativeFetchedProofWords: nativeProofWords,
      signaturesInNativeMessages: transmittedSignatures, minimalCommonProofWords: compactWords,
      signatureBytes: sig.signature.length, publicKeyBytes: writer.key.length,
      checkedSuccessorLength: writer.version, root: roots[0].hash.toString('hex') }
  } finally {
    await Promise.all([call(reader.feed, 'close'), call(writer.feed, 'close')])
    await rm(root, { recursive: true, force: true })
  }
}

async function main () {
  assert.equal(execFileSync('git', ['-C', upstream, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(), pinned)
  const cases = []
  for (const height of [3, 4, 5, 6]) cases.push(await experiment(height))
  console.log(JSON.stringify({
    git: pinned, hypertrie: fromUpstream('./package.json').version,
    hypercore: fromUpstream('hypercore/package.json').version,
    crypto: fromUpstream('hypercore-crypto/package.json').version,
    protocol: fromUpstream('simple-hypercore-protocol/package.json').version, node: process.version,
    signatureAuthority: 'local deterministic single-writer test key', cases
  }, null, 2))
}

main().catch(error => { console.error(error); process.exitCode = 1 })
