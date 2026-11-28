import { HttpError, InvalidResponseError, request } from '../../services/api'

export const roles = ['ADMINISTRATOR', 'INVESTIGATOR', 'REVIEWER'] as const
export type Role = typeof roles[number]
export type User = {
  id: string
  username: string
  display_name: string
  email: string
  role: Role
  is_active: boolean
  must_change_password: boolean
}
export type LoginSession = {
  id: string
  created_at: string
  expires_at: string
  last_used_at: string | null
  current: boolean
}

export function parseUser(value: unknown): User {
  if (!value || typeof value !== 'object') throw new InvalidResponseError()
  const data = value as Record<string, unknown>
  const { id, username, display_name, email, role, is_active, must_change_password } = data
  if (
    typeof id !== 'string' || typeof username !== 'string' || typeof display_name !== 'string' ||
    typeof email !== 'string' || typeof is_active !== 'boolean' ||
    typeof must_change_password !== 'boolean' || !roles.includes(role as Role)
  ) throw new InvalidResponseError()
  return { id, username, display_name, email, role: role as Role, is_active, must_change_password }
}

export function status(error: unknown, code: number): boolean {
  return error instanceof HttpError && error.status === code
}

let localLock: Promise<unknown> = Promise.resolve()
async function coordinate<T>(action: () => Promise<T>): Promise<T> {
  if (navigator.locks) return await navigator.locks.request('forensix-auth', action)
  const next = localLock.then(action, action)
  localLock = next.catch(() => undefined)
  return next
}

export async function csrfToken() {
  const csrf = await request('/auth/csrf', {}, true)
  if (!csrf || typeof csrf !== 'object' || !('token' in csrf) || typeof csrf.token !== 'string') {
    throw new InvalidResponseError()
  }
  return csrf.token
}

async function write(path: string, method: string, payload?: object, timeout?: number) {
  const headers: Record<string, string> = { 'X-CSRF-Token': await csrfToken() }
  if (payload) headers['Content-Type'] = 'application/json'
  return request(path, { method, headers, referrerPolicy: "same-origin", body: payload ? JSON.stringify(payload) : undefined }, true, timeout)
}

function currentUser() {
  return request('/auth/me', {}, true).then(parseUser)
}

let restoreFlight: Promise<User | null> | undefined

export function restoreSession() {
  if (!restoreFlight) {
    restoreFlight = currentUser().catch((error: unknown) => {
      if (!status(error, 401)) throw error
      return coordinate(async () => {
        try {
          // A different tab may have refreshed the shared cookies while this tab waited.
          return await currentUser()
        } catch (error) {
          if (!status(error, 401)) throw error
        }
        try {
          return parseUser(await write('/auth/refresh', 'POST'))
        } catch (error) {
          if (status(error, 401)) return null
          throw error
        }
      })
    }).finally(() => { restoreFlight = undefined })
  }
  return restoreFlight
}

export function login(username: string, password: string) {
  return coordinate(() => write('/auth/login', 'POST', { username, password }).then(parseUser))
}

export function protectedWrite(path: string, method: string, payload?: object) {
  // Mutations are never retried automatically after an uncertain response.
  return coordinate(() => write(path, method, payload))
}

export function protectedLongWrite(path: string) {
  return write(path, 'POST', undefined, 1_200_000)
}

export async function protectedGet(path: string, signal?: AbortSignal) {
  try {
    return await request(path, { signal }, true)
  } catch (error) {
    if (!status(error, 401) || !(await restoreSession())) throw error
    return request(path, { signal }, true)
  }
}

export function parseSessions(value: unknown): LoginSession[] {
  if (!Array.isArray(value)) throw new InvalidResponseError()
  return value.map((row: Record<string, unknown>) => {
    if (!row || typeof row.id !== 'string' || typeof row.created_at !== 'string' ||
      typeof row.expires_at !== 'string' || typeof row.current !== 'boolean' ||
      (row.last_used_at !== null && typeof row.last_used_at !== 'string')) {
      throw new InvalidResponseError()
    }
    return { id: row.id, created_at: row.created_at, expires_at: row.expires_at,
      last_used_at: row.last_used_at, current: row.current }
  })
}

export function displayRole(role: Role): string {
  return role[0] + role.slice(1).toLowerCase()
}
