// Node 24+. This module signs AWSP envelopes and verifies canonical service replies.
import { createHash, createPublicKey, randomBytes, sign, verify } from 'node:crypto'
import type { KeyObject } from 'node:crypto'

export type Json = string | boolean | null | number | Json[] | { [k: string]: Json }
export type Command = { kind: string, [k: string]: Json }
export type Envelope = {
  v: 'AWSP/1', aud: string, kid: string, iat: number, exp: number,
  nonce: string, body: Command, sig: string
}
const prefix = Buffer.from('AWSP/1\0envelope\0')
const audit = Buffer.from('AWSP/1\0audit\0')
const spki = Buffer.from('302a300506032b6570032100', 'hex')

export function sha256(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex')
}

function render(value: Json): string {
  if (typeof value === 'number' && !Number.isSafeInteger(value)) throw Error('unsafe number')
  if (typeof value === 'string' && /[^ -~]/.test(value)) throw Error('non-printable value')
  if (value === null || ['boolean','number','string'].includes(typeof value)) {
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) return '[' + Array.from(value, render).join(',') + ']'
  if (typeof value !== 'object' || Object.getPrototypeOf(value) !== Object.prototype) {
    throw Error('expected JSON object')
  }
  return '{' + Object.keys(value).sort().map(k => render(k)+':'+render(value[k])).join(',') + '}'
}

export const canonical = (value: Json): Buffer => Buffer.from(render(value), 'ascii')

export function envelope(key: KeyObject, audience: string, body: Command,
                         now = Math.floor(Date.now()/1000), ttl = 60,
                         nonce = randomBytes(16).toString('hex')): Envelope {
  if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519') throw Error('Ed25519 required')
  if (!Number.isInteger(ttl) || ttl < 1 || ttl > 120) throw Error('invalid lifetime')
  const raw = createPublicKey(key).export({type:'spki',format:'der'}).subarray(-32)
  const unsigned = {v: 'AWSP/1' as const, aud: audience, kid: sha256(raw), iat: now,
                    exp: now + ttl, nonce, body}
  const sig = sign(null, Buffer.concat([prefix,canonical(unsigned)]), key).toString('hex')
  return {...unsigned, sig}
}

export function verifyReceipt(raw: Buffer, request: Envelope, publicHex: string,
                              policyHash: string, now = Math.floor(Date.now()/1000)) {
  if (raw.length > 262144 || !/^[a-f0-9]{64}$/.test(publicHex)) throw Error('invalid input')
  const reply = JSON.parse(raw.toString('utf8'))
  if (!canonical(reply).equals(raw)) throw Error('non-canonical receipt')
  const {sig,...unsigned} = reply
  const pub = Buffer.from(publicHex,'hex')
  const key = createPublicKey({key:Buffer.concat([spki,pub]), type:'spki', format:'der'})
  if (reply.v !== 'AWSP/1' || reply.aud !== request.aud || reply.kid !== sha256(pub) ||
      !/^[a-f0-9]{128}$/.test(sig) ||
      !verify(null, Buffer.concat([prefix,canonical(unsigned)]),key,Buffer.from(sig,'hex'))) {
    throw Error('untrusted receipt')
  }
  const {event, digest, sig: eventSig} = reply.body.record
  if (reply.body.kind !== 'result' || digest !== sha256(canonical(event)) ||
      !/^[a-f0-9]{128}$/.test(eventSig) ||
      !verify(null,Buffer.concat([audit,Buffer.from(digest,'hex')]),key,Buffer.from(eventSig,'hex'))) {
    throw Error('invalid event')
  }
  const execution = request.body.kind === 'execute'
  if (event.command_hash !== sha256(canonical(request)) || event.policy_hash !== policyHash ||
      event.kind !== request.body.kind || event.timestamp !== reply.iat ||
      !(request.iat <= reply.iat && reply.iat <= now && now < reply.exp) ||
      reply.exp - reply.iat > 30 || (execution && reply.exp > Math.min(request.exp, reply.iat+5))) {
    throw Error('receipt binding or freshness mismatch')
  }
  if (event.outcome !== (execution ? 'allow' : 'accepted')) throw Error('permission denied')
  return event
}
