import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { getHealth, getReadiness, UnavailableError } from './api.ts'

describe('system API client', () => {
  it('reads liveness and version from the health endpoint', async (t) => {
    const fetch = t.mock.method(globalThis, 'fetch', async () => Response.json({
      status: 'healthy', service: 'forensix-api', version: '9.8.7',
    }))
    assert.deepEqual(await getHealth(), { version: '9.8.7' })
    const [url, options] = fetch.mock.calls[0].arguments
    assert.equal(url, '/api/v1/health')
    assert.equal(options?.cache, 'no-store')
  })

  it('accepts confirmed database readiness', async (t) => {
    const fetch = t.mock.method(globalThis, 'fetch', async () => Response.json({ status: 'ready' }))
    assert.equal(await getReadiness(), 'ready')
    assert.equal(fetch.mock.calls[0].arguments[0], '/api/v1/health/ready')
  })

  for (const status of [502, 503, 504]) {
    it(`handles HTTP ${status} as unavailable`, async (t) => {
      t.mock.method(globalThis, 'fetch', async () => new Response(null, { status }))
      await assert.rejects(getReadiness(), UnavailableError)
    })
  }

  it('rejects an unexpected successful payload', async (t) => {
    t.mock.method(globalThis, 'fetch', async () => Response.json({ status: 'unknown' }))
    await assert.rejects(getHealth(), /Invalid liveness response/)
  })

  it('propagates network failures', async (t) => {
    t.mock.method(globalThis, 'fetch', async () => { throw new TypeError('Failed to fetch') })
    await assert.rejects(getHealth(), TypeError)
  })
})
