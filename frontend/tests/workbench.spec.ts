import path from 'node:path'
import process from 'node:process'
import { expect, test, type Page } from '@playwright/test'

const health = { status: 'healthy', service: 'forensix-api', version: '0.1.0' }
const info = { name: 'ForensiX', version: '0.1.0' }

const profile = {
  id: 'test-administrator', username: 'test_admin', display_name: 'Test administrator',
  role: 'ADMINISTRATOR', email: 'admin@example.test', is_active: true, must_change_password: false,
}

test.beforeEach(async ({ page }) => {
  await page.route('**/api/v1/auth/me', (route) => route.fulfill({ json: profile }))
  await page.route('**/api/v1/dashboard/summary', (route) => route.fulfill({
    json: { total: 0, counts: { OPEN: 0, UNDER_ANALYSIS: 0, UNDER_REVIEW: 0, CLOSED: 0, ARCHIVED: 0 }, recent: [] },
  }))
  await page.route('**/api/v1/cases?*', (route) => route.fulfill({
    json: { items: [], total: 0, page: 1, page_size: 20 },
  }))
})

async function mockHealth(page: Page) {
  await page.route('**/api/v1/health', (route) => route.fulfill({ json: health }))
  await page.route('**/api/v1/health/ready', (route) => route.fulfill({ json: { status: 'ready' } }))
  await page.route('**/api/v1/system/info', (route) => route.fulfill({ json: info }))
}

test('root opens the dashboard and renders the application shell', async ({ page }) => {
  await mockHealth(page)
  await page.goto('/')
  await expect(page).toHaveURL(/\/dashboard$/)
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
  await expect(page.getByRole('navigation', { name: 'Primary' })).toBeVisible()
  await expect(page.getByRole('navigation', { name: 'Breadcrumb' })).toBeVisible()
  const overview = page.getByRole('region', { name: 'Workspace overview' })
  await expect(overview.getByText('Unavailable', { exact: true })).toHaveCount(3)
  await expect(page.getByRole('region', { name: 'Investigation workspace' }).getByText('No visible cases')).toBeVisible()
  await expect(page.getByRole('contentinfo', { name: 'Workbench status' })).toContainText('Local deployment')
  await expect(page.getByRole('contentinfo').locator('time')).toContainText('UTC')
})

test('sidebar highlights routes and supports keyboard navigation', async ({ page }) => {
  await mockHealth(page)
  await page.goto('/dashboard')
  const navigation = page.getByRole('navigation', { name: 'Primary' })
  await expect(navigation.getByRole('link', { name: 'Dashboard' })).toHaveAttribute('aria-current', 'page')
  await navigation.getByRole('link', { name: 'Cases', exact: true }).focus()
  await page.keyboard.press('Enter')
  await expect(navigation.getByRole('link', { name: 'Cases', exact: true })).toHaveAttribute('aria-current', 'page')
  await expect(page.getByRole('main')).toBeFocused()
  await expect(page.getByRole('heading', { name: 'No visible cases' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'New Case' })).toBeVisible()
})

test('sidebar collapse persists and collapsed entries have a focus tooltip', async ({ page }) => {
  await mockHealth(page)
  await page.goto('/dashboard')
  await page.getByRole('button', { name: 'Collapse sidebar', exact: true }).click()
  await page.reload()
  await expect(page.getByRole('button', { name: 'Expand sidebar', exact: true })).toHaveAttribute('aria-expanded', 'false')
  const dashboard = page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'Dashboard' })
  await dashboard.focus()
  await expect(page.locator('body > span').filter({ hasText: /^Dashboard$/ })).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.locator('body > span').filter({ hasText: /^Dashboard$/ })).toHaveCount(0)
  await page.getByRole('button', { name: 'Expand navigation' }).click()
  await expect(page.getByRole('button', { name: 'Collapse sidebar', exact: true })).toBeVisible()
})

test('case navigation stays unavailable and all case deep links resolve safely', async ({ page }) => {
  await mockHealth(page)
  await page.goto('/cases')
  const files = page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: /File Explorer/ })
  await expect(files).toBeDisabled()
  await files.focus()
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/\/cases$/)

  await page.goto('/cases/unverified-id')
  await expect(page.getByRole('heading', { name: 'Case unavailable' })).toBeVisible()
  await page.goto('/cases/unverified-id/files')
  await expect(page.getByRole('heading', { name: 'Case unavailable' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'File Explorer' })).toHaveCount(0)

  const id = '0f995b59-3ce6-48e6-9dc0-13c810d581b4'
  const stamp = '2026-11-28T15:00:00Z'
  await page.route(`**/api/v1/cases/${id}`, (route) => route.fulfill({ json: {
    id, case_number: 'FX-2026-0042', title: 'Synthetic authorized case', status: 'OPEN',
    priority: 'MEDIUM', classification: 'INTERNAL', created_at: stamp, updated_at: stamp,
    content_access: true, description: null, lead_investigator: null, can_edit: true,
    version: 1, can_manage_members: false, can_add_note: true, transitions: [],
  } }))
  for (const [route, label] of [
    ['evidence', 'Evidence'], ['files', 'File Explorer'], ['deleted-files', 'Deleted Files'],
    ['carving', 'File Carving'], ['signatures', 'Signature Analysis'], ['hashes', 'Hash Analysis'],
    ['yara', 'YARA Scanner'], ['artifacts', 'Artifacts'], ['timeline', 'Timeline'],
    ['search', 'Search'], ['findings', 'Findings'], ['custody', 'Chain of Custody'], ['reports', 'Reports'],
  ]) {
    await page.goto(`/cases/${id}/${route}`)
    await expect(page.getByRole('heading', { level: 1, name: label })).toBeVisible()
    await expect(page.getByRole('link', { name: 'FX-2026-0042 · Case overview' })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Module unavailable' })).toBeVisible()
  }
  const nav = page.getByRole('navigation', { name: 'Primary' })
  await expect(nav.getByRole('link', { name: /Reports/ })).toHaveAttribute('aria-current', 'page')
  await expect(nav.locator('[aria-current="page"]')).toHaveCount(1)
})

test('administration and unknown routes present their correct views', async ({ page }) => {
  await mockHealth(page)
  await page.route('**/api/v1/users?*', (route) => route.fulfill({ json: { items: [], total: 0, page_size: 20 } }))
  await page.goto('/administration')
  await expect(page.getByRole('heading', { name: 'User management' })).toBeVisible()
  await expect(page.getByText('No accounts match the selected filters.')).toBeVisible()
  await page.goto('/cases/unverified-id/unknown-module')
  await expect(page.getByRole('heading', { name: 'Page not found' })).toBeVisible()
  await page.getByRole('link', { name: 'Back to Dashboard' }).click()
  await expect(page).toHaveURL(/\/dashboard$/)
})

test('health shows loading before all three checks settle', async ({ page }) => {
  let release!: () => void
  const pending = new Promise<void>((resolve) => { release = resolve })
  await page.route('**/api/v1/{health,health/ready,system/info}', async (route) => {
    await pending
    const pathname = new URL(route.request().url()).pathname
    const json = pathname.endsWith('/ready') ? { status: 'ready' } : pathname.endsWith('/info') ? info : health
    await route.fulfill({ json })
  })
  await page.goto('/system')
  try {
    await expect(page.getByRole('region', { name: 'API liveness' }).getByRole('status')).toHaveText('Checking')
    await expect(page.getByRole('region', { name: 'Database readiness' }).getByRole('status')).toHaveText('Checking')
    await expect(page.getByRole('button', { name: 'Refreshing…' })).toBeDisabled()
  } finally {
    release()
  }
  await expect(page.getByRole('region', { name: 'API liveness' }).getByRole('status')).toHaveText('Healthy')
})

test('health distinguishes network and HTTP errors, partial availability, and recovery', async ({ page }) => {
  let phase: 'healthy' | 'database-down' | 'network-down' = 'healthy'
  await page.route('**/api/v1/health', (route) => phase === 'network-down' ? route.abort() : route.fulfill({ json: health }))
  await page.route('**/api/v1/health/ready', (route) => phase === 'database-down'
    ? route.fulfill({ status: 503 }) : route.fulfill({ json: { status: 'ready' } }))
  await page.route('**/api/v1/system/info', (route) => phase === 'network-down'
    ? route.fulfill({ status: 500 }) : route.fulfill({ json: info }))
  await page.goto('/system')
  const api = page.getByRole('region', { name: 'API liveness' })
  const database = page.getByRole('region', { name: 'Database readiness' })
  const refresh = page.getByRole('button', { name: 'Refresh checks' })
  await expect(api.getByRole('status')).toHaveText('Healthy')
  const previousReady = await database.locator('time').getAttribute('datetime')
  phase = 'database-down'
  await refresh.click()
  await expect(api.getByRole('status')).toHaveText('Healthy')
  await expect(database.getByRole('status')).toHaveText('Unavailable')
  await expect(database.getByText('Service unavailable (HTTP 503).')).toBeVisible()
  await expect(database.locator('time')).toHaveAttribute('datetime', previousReady ?? '')
  phase = 'network-down'
  await refresh.click()
  await expect(api.getByText('Network request failed or timed out.')).toBeVisible()
  await expect(database.getByRole('status')).toHaveText('Ready')
  await expect(page.getByRole('alert')).toContainText('Unexpected HTTP status 500.')
  phase = 'healthy'
  await refresh.click()
  await expect(api.getByRole('status')).toHaveText('Healthy')
  await expect(database.getByRole('status')).toHaveText('Ready')
  await expect(page.getByRole('alert')).toHaveCount(0)
})

test('settings persist, and reset confirmation restores focus and defaults', async ({ page }) => {
  await mockHealth(page)
  await page.goto('/settings')
  await page.getByLabel('Sidebar', { exact: true }).selectOption('collapsed')
  await page.getByLabel('Display density').selectOption('compact')
  await page.getByLabel('Display timezone').selectOption('local')
  await page.reload()
  await expect(page.getByLabel('Sidebar', { exact: true })).toHaveValue('collapsed')
  await expect(page.getByLabel('Display density')).toHaveValue('compact')
  await expect(page.getByLabel('Display timezone')).toHaveValue('local')
  await expect(page.locator('.workbench')).toHaveAttribute('data-density', 'compact')
  await expect(page.getByRole('contentinfo').locator('time')).toContainText('GMT+5')
  const reset = page.getByRole('button', { name: 'Reset defaults' })
  await reset.click()
  const dialog = page.getByRole('dialog', { name: 'Reset display preferences?' })
  await expect(dialog).toBeVisible()
  await expect(dialog.getByRole('button', { name: 'Close dialog' })).toBeFocused()
  await page.keyboard.press('Escape')
  await expect(dialog).toBeHidden()
  await expect(reset).toBeFocused()
  await reset.click()
  await dialog.getByRole('button', { name: 'Reset preferences' }).click()
  await expect(page.getByText('Display preferences reset.')).toBeVisible()
  await expect(page.getByLabel('Display timezone')).toHaveValue('utc')
  await expect(page.getByLabel('Display density')).toHaveValue('comfortable')
})

for (const width of [1920, 1440, 1280, 820, 390]) {
  test(`workspace fits a ${width}px viewport`, async ({ page }) => {
    await mockHealth(page)
    await page.setViewportSize({ width, height: width === 1920 ? 1080 : 900 })
    await page.goto('/dashboard')
    await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
    await expect(page.locator('.workbench')).toHaveAttribute('data-sidebar', width < 1024 ? 'collapsed' : 'expanded')
    expect(await page.getByRole('main').evaluate((main) => main.scrollWidth)).toBeLessThanOrEqual(
      await page.getByRole('main').evaluate((main) => main.clientWidth),
    )
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width)
  })
}

test('live deployment integrates real health, information, and readiness responses', async ({ page }) => {
  test.skip(!process.env.FORENSIX_LIVE_HEALTH, 'Requires the real Compose deployment')
  const errors: string[] = []
  page.on('pageerror', (error) => errors.push(error.message))
  for (const endpoint of ['health', 'health/ready', 'system/info']) {
    const response = await page.request.get(`/api/v1/${endpoint}`)
    expect(response.ok()).toBe(true)
    expect(response.headers()['x-request-id']).toBeTruthy()
  }
  await page.unroute('**/api/v1/auth/me')
  await page.unroute('**/api/v1/dashboard/summary')
  await page.unroute('**/api/v1/cases?*')
  await page.goto('/system')
  await page.getByLabel('Username').fill(process.env.FORENSIX_TEST_ADMIN_USERNAME ?? '')
  await page.getByLabel('Password', { exact: true }).fill(process.env.FORENSIX_TEST_ADMIN_PASSWORD ?? '')
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page.getByRole('region', { name: 'API liveness' }).getByRole('status')).toHaveText('Healthy')
  await expect(page.getByRole('region', { name: 'Database readiness' }).getByRole('status')).toHaveText('Ready')
  await expect(page.getByRole('region', { name: 'Application information' })).toContainText('ForensiX')
  await expect(page.getByRole('region', { name: 'Application information' })).toContainText('0.1.0')
  expect(errors).toEqual([])

  const directory = process.env.FORENSIX_SCREENSHOT_DIR
  if (directory) {
    for (const [route, filename] of [
      ['/system', 'system-health'], ['/dashboard', 'dashboard'], ['/cases', 'cases'],
      ['/settings', 'settings'],
    ]) {
      await page.goto(route)
      await expect(page.getByRole('main').getByRole('heading', { level: 1 })).toBeVisible()
      await expect(page.getByRole('contentinfo')).toContainText('Ready')
      await page.screenshot({ path: path.join(directory, `${filename}.png`) })
    }
  }
})
