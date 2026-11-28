import { randomUUID } from 'node:crypto'
import path from 'node:path'
import process from 'node:process'
import { expect, test, type Page } from '@playwright/test'

const admin = { id: 'admin', username: 'tester', email: 'admin@example.test', display_name: 'Synthetic administrator',
  role: 'ADMINISTRATOR', is_active: true, must_change_password: false }

async function fillLogin(page: Page, username: string, password: string) {
  await page.getByLabel('Username').fill(username)
  await page.getByLabel('Password', { exact: true }).fill(password)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
}

test('session loads without a protected-content flash, then redirects to accessible login', async ({ page }) => {
  let release!: () => void
  const wait = new Promise<void>((resolve) => { release = resolve })
  await page.route('**/api/v1/auth/me', async (route) => {
    await wait
    await route.fulfill({ status: 401 })
  })
  await page.route('**/api/v1/auth/csrf', (route) => route.fulfill({ json: { token: 'test' } }))
  await page.route('**/api/v1/auth/refresh', (route) => route.fulfill({ status: 401 }))
  await page.goto('/cases')
  await expect(page.getByText('Checking session…')).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Cases' })).toHaveCount(0)
  release()
  await expect(page).toHaveURL(/\/login$/)
  await expect(page.getByText('Digital Forensics Evidence Analyzer')).toBeVisible()
  await page.getByRole('button', { name: 'Show password' }).focus()
  await page.keyboard.press('Enter')
  await expect(page.getByLabel('Password', { exact: true })).toHaveAttribute('type', 'text')
})

test('login errors and throttle feedback are distinct, and success restores the intended route', async ({ page }) => {
  let state = 401
  await page.route('**/api/v1/cases?*', (route) => route.fulfill({
    json: { items: [], total: 0, page: 1, page_size: 20 },
  }))
  await page.route('**/api/v1/auth/me', (route) => route.fulfill({ status: 401 }))
  await page.route('**/api/v1/auth/csrf', (route) => route.fulfill({ json: { token: 'test' } }))
  await page.route('**/api/v1/auth/refresh', (route) => route.fulfill({ status: 401 }))
  await page.route('**/api/v1/auth/login', (route) => state === 200
    ? route.fulfill({ json: admin })
    : route.fulfill({ status: state, headers: { 'Retry-After': '42' } }))
  await page.goto('/cases')
  await fillLogin(page, 'tester', 'synthetic test password')
  await expect(page.getByRole('alert')).toContainText('Invalid username or password.')
  state = 429
  await fillLogin(page, 'tester', 'synthetic test password')
  await expect(page.getByRole('alert')).toContainText('42 seconds')
  state = 200
  await fillLogin(page, 'tester', 'synthetic test password')
  await expect(page).toHaveURL(/\/cases$/)
  await expect(page.getByRole('heading', { name: 'No visible cases' })).toBeVisible()
})

test('session restoration refreshes once, and expiration returns to login', async ({ page }) => {
  let phase = 'refresh'
  let refreshes = 0
  await page.route('**/api/v1/auth/me', (route) => phase === 'authenticated'
    ? route.fulfill({ json: admin }) : route.fulfill({ status: 401 }))
  await page.route('**/api/v1/auth/csrf', (route) => route.fulfill({ json: { token: 'test' } }))
  await page.route('**/api/v1/auth/refresh', (route) => {
    refreshes++
    if (phase === 'expired') return route.fulfill({ status: 401 })
    phase = 'authenticated'
    return route.fulfill({ json: admin })
  })
  await page.goto('/dashboard')
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
  await page.reload()
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
  expect(refreshes).toBe(1)
  phase = 'expired'
  await page.reload()
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  expect(refreshes).toBe(2)
})

test('reviewers see role-based navigation and protected administration denial', async ({ page }) => {
  await page.route('**/api/v1/auth/me', (route) => route.fulfill({ json: { ...admin, role: 'REVIEWER' } }))
  await page.goto('/administration')
  await expect(page.getByRole('heading', { name: 'Access denied' })).toBeVisible()
  await expect(page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'Administration' })).toHaveCount(0)
})

test('an authentication outage keeps protected pages hidden and can recover', async ({ page }) => {
  let available = false
  await page.route('**/api/v1/auth/me', (route) => available
    ? route.fulfill({ json: admin }) : route.fulfill({ status: 503 }))
  await page.goto('/dashboard')
  await expect(page.getByRole('alert')).toContainText('authentication service is unavailable')
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toHaveCount(0)
  available = true
  await page.getByRole('button', { name: 'Retry connection' }).click()
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
})

test('live administrator creates an account, user changes password, then loses access on deactivation',
  async ({ page, browser }) => {
    test.skip(!process.env.FORENSIX_TEST_ADMIN_PASSWORD, 'Requires an isolated Compose admin')
    const name = `web_${randomUUID().replaceAll('-', '')}`
    const temporary = `Test only – ${randomUUID()}`
    const permanent = `Test only replacement – ${randomUUID()}`
    const directory = process.env.FORENSIX_SCREENSHOT_DIR
    await page.goto('/administration')
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
    if (directory) await page.screenshot({ path: path.join(directory, 'login.png') })
    await fillLogin(page, process.env.FORENSIX_TEST_ADMIN_USERNAME ?? '', process.env.FORENSIX_TEST_ADMIN_PASSWORD ?? '')
    await expect(page.getByRole('heading', { name: 'User management' })).toBeVisible()
    // Real tabs share cookies. Force an expired-access scenario without exposing the refresh value.
    const context = page.context()
    const tab = await context.newPage()
    let refreshes = 0
    const trackRefresh = (request: import('@playwright/test').Request) => {
      if (request.url().endsWith('/api/v1/auth/refresh')) refreshes++
    }
    context.on('request', trackRefresh)
    try {
      await context.clearCookies({ name: /forensix_access$/ })
      await Promise.all([page.reload(), tab.goto('/dashboard')])
      await expect(page.getByRole('heading', { name: 'User management' })).toBeVisible()
      await expect(tab.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
      expect(refreshes).toBe(1)
    } finally {
      context.off('request', trackRefresh)
      await tab.close()
    }
    await page.getByRole('button', { name: 'Create user' }).click()
    const dialog = page.getByRole('dialog', { name: 'Create user' })
    await dialog.getByLabel('Username').fill(name)
    await dialog.getByLabel('Display name').fill('Synthetic browser account')
    await dialog.getByLabel('Email').fill(`${name}@example.test`)
    await dialog.getByLabel('Temporary password').fill(temporary)
    await dialog.getByRole('button', { name: 'Create user' }).click()
    await expect(dialog).toBeHidden()
    await page.getByLabel('Search users').fill(name)
    const row = page.getByRole('row').filter({ hasText: name })
    await expect(row).toContainText('Password change required')
    if (directory) await page.screenshot({ path: path.join(directory, 'administration.png') })
    const cookies = await page.context().cookies()
    expect(cookies.filter((cookie) => /forensix_(access|refresh)$/.test(cookie.name))).toHaveLength(2)
    expect(await page.evaluate(() => document.cookie)).not.toMatch(/forensix_(access|refresh)/)

    const other = await browser.newContext({ baseURL: process.env.FORENSIX_TEST_URL })
    try {
      const userPage = await other.newPage()
      await userPage.goto('/dashboard')
      await fillLogin(userPage, name, temporary)
      await expect(userPage.getByRole('heading', { name: 'Change password' })).toBeVisible()
      await userPage.getByLabel('Current password').fill(temporary)
      await userPage.getByLabel('New password', { exact: true }).fill(permanent)
      await userPage.getByLabel('Confirm new password').fill(permanent)
      await userPage.getByRole('button', { name: 'Change password' }).click()
      await expect(userPage.getByRole('heading', { name: 'Sign in' })).toBeVisible()
      await fillLogin(userPage, name, permanent)
      await expect(userPage.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
      await userPage.goto('/account')
      await expect(userPage.getByText('Current session', { exact: true })).toBeVisible()
      if (directory) await userPage.screenshot({ path: path.join(directory, 'account.png') })
      await userPage.getByRole('button', { name: 'Revoke', exact: true }).click()
      await userPage.getByRole('button', { name: 'Revoke session', exact: true }).click()
      await expect(userPage.getByRole('heading', { name: 'Sign in' })).toBeVisible()
      await fillLogin(userPage, name, permanent)
      await expect(userPage.getByRole('heading', { name: 'Account' })).toBeVisible()

      await row.getByRole('button', { name: 'Deactivate' }).click()
      await page.getByRole('button', { name: 'Deactivate account', exact: true }).click()
      await expect(row).toContainText('Inactive')
      await userPage.reload()
      await expect(userPage.getByRole('heading', { name: 'Sign in' })).toBeVisible()
      await page.locator('summary').filter({ hasText: 'Administrator' }).click()
      await page.getByRole('button', { name: 'Sign out', exact: true }).click()
      await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
    } finally {
      await other.close()
    }
  },
)
