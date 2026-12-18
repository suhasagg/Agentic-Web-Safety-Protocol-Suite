import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createPrivateKey } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { canonical, sha256, envelope, verifyReceipt } from './index.ts'

const fixture = JSON.parse(readFileSync(new URL('../../specifications/conformance.json',
                                                 import.meta.url),'utf8'))
const {request, reply, server, now, policy_hash} = fixture
test('same signature and request digest as the Python service', () => {
  const seed = sha256(Buffer.from('public AWSP test operator'))
  const key = createPrivateKey({format:'der',type:'pkcs8',
    key:Buffer.from('302e020100300506032b657004220420'+seed,'hex')})
  assert.deepEqual(envelope(key,request.aud,request.body,now,60,request.nonce),request)
  assert.equal(sha256(canonical(request)),fixture.request_hash)
})
test('checks signed decisions, pinning and freshness', () => {
  const raw = canonical(reply)
  assert.equal(verifyReceipt(raw,request,server,policy_hash,now).outcome,'accepted')
  assert.throws(() => verifyReceipt(raw,request,server,policy_hash,now+30))
  assert.throws(() => verifyReceipt(raw,request,server,'0'.repeat(64),now))
  assert.throws(() => verifyReceipt(canonical({...reply,exp:now+100}),request,server,policy_hash,now))
})
test('rejects nonportable objects', () => {
  assert.throws(() => canonical({a:1.1}))
  assert.throws(() => canonical({a:'\n'}))
})
