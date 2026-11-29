import { randomUUID } from 'node:crypto'
import path from 'node:path'
import process from 'node:process'
import { expect, test, type Browser, type Page } from '@playwright/test'

test.use({ actionTimeout: 8000 })

const origin = process.env.FORENSIX_TEST_URL ?? 'http://127.0.0.1:3100'
const profile = { id: 'investigator', username: 'fixture', display_name: 'Synthetic investigator',
  role: 'INVESTIGATOR', email: 'investigator@example.test', is_active: true, must_change_password: false }

async function signIn(page: Page, username: string, password: string) {
  await page.getByLabel('Username').fill(username)
  await page.getByLabel('Password', { exact: true }).fill(password)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
}

async function protectedPost(page: Page, route: string, data: object) {
  const response = await page.request.get('/api/v1/auth/csrf')
  const { token } = await response.json()
  return page.request.post(`/api/v1${route}`, {
    data, headers: { Origin: origin, 'X-CSRF-Token': token },
  })
}

async function provisionInvestigator(admin: Page, browser: Browser, role: 'INVESTIGATOR' | 'REVIEWER') {
  const name = `case_${randomUUID().replaceAll('-', '')}`
  const temporary = `Synthetic bootstrap ${randomUUID()}`
  const password = `Synthetic case workflow ${randomUUID()}`
  const display = role === 'INVESTIGATOR' ? 'Synthetic lead investigator' : 'Synthetic case reviewer'
  const response = await protectedPost(admin, '/users', {
    username: name, display_name: display, email: `${name}@example.test`, role, password: temporary,
  })
  expect(response.status()).toBe(201)
  const { id } = await response.json()
  const context = await browser.newContext({ baseURL: origin })
  const page = await context.newPage()
  await page.goto('/dashboard')
  await signIn(page, name, temporary)
  await expect(page.getByRole('heading', { name: 'Change password' })).toBeVisible()
  await page.getByLabel('Current password').fill(temporary)
  await page.getByLabel('New password', { exact: true }).fill(password)
  await page.getByLabel('Confirm new password').fill(password)
  await page.getByRole('button', { name: 'Change password' }).click()
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  await signIn(page, name, password)
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
  return { context, page, id, display }
}

async function createCase(page: Page, title: string, description: string) {
  await page.goto('/cases')
  await page.getByRole('button', { name: 'New Case' }).click()
  const dialog = page.getByRole('dialog', { name: 'New case' })
  await dialog.getByLabel('Case title').fill(title)
  await dialog.getByLabel('Description', { exact: true }).fill(description)
  await dialog.getByRole('button', { name: 'Create case' }).click()
  await expect(page.getByRole('heading', { name: title })).toBeVisible()
  return new URL(page.url()).pathname
}

async function move(page: Page, action: string, reason?: string) {
  await page.getByRole('tab', { name: 'Overview' }).click()
  await page.getByRole('button', { name: action, exact: true }).click()
  const dialog = page.getByRole('dialog', { name: action })
  if (reason) await dialog.getByLabel('Reason (required)', { exact: true }).fill(reason)
  await dialog.getByRole('button', { name: 'Confirm transition' }).click()
  await expect(dialog).toBeHidden()
}

test('case route verifies scope before rendering and drops context on a later denial', async ({ page }) => {
  const id = '3068af8b-86dd-4127-9366-0d46bc60bb89'
  let release!: () => void
  let denied = false
  const waiting = new Promise<void>((resolve) => { release = resolve })
  await page.route('**/api/v1/auth/me', (route) => route.fulfill({ json: profile }))
  await page.route(`**/api/v1/cases/${id}`, async (route) => {
    await waiting
    if (denied) return route.fulfill({ status: 404 })
    const stamp = '2026-11-28T12:00:00Z'
    return route.fulfill({ json: { id, case_number: 'FX-2026-0001', title: 'Restricted test case',
      status: 'OPEN', priority: 'MEDIUM', classification: 'RESTRICTED', created_at: stamp,
      updated_at: stamp, lead_investigator: null, content_access: true, description: 'Sensitive test description',
      transitions: [], version: 1, can_edit: false, can_manage_members: false, can_add_note: false } })
  })
  await page.route(`**/api/v1/cases/${id}/*?*`, (route) => route.fulfill({
    json: { items: [], total: 0, page: 1, page_size: 20 },
  }))
  await page.goto(`/cases/${id}`)
  await expect(page.getByRole('status').filter({ hasText: 'Validating case access' })).toBeVisible()
  await expect(page.getByText('Sensitive test description')).toHaveCount(0)
  release()
  await expect(page.getByText('Sensitive test description')).toBeVisible()
  denied = true
  await expect(page.getByRole('heading', { name: 'Case unavailable' })).toBeVisible({ timeout: 8000 })
  await expect(page.getByText('Sensitive test description')).toHaveCount(0)
  await expect(page.getByRole('navigation', { name: 'Primary' }).getByRole('link', {
    name: /requires an active investigation assignment/,
  }).first()).toBeDisabled()
})

test('a case validation outage offers retry without exposing case data', async ({ page }) => {
  const id = 'ee9f1158-8269-46e2-8177-e841f26f4099'
  let recovering = false
  await page.route('**/api/v1/auth/me', (route) => route.fulfill({ json: profile }))
  await page.route(`**/api/v1/cases/${id}`, (route) => route.fulfill({ status: recovering ? 404 : 503 }))
  await page.goto(`/cases/${id}`)
  await expect(page.getByRole('alert')).toContainText('Unable to validate case access.')
  await expect(page.getByRole('tab', { name: 'Notes' })).toHaveCount(0)
  recovering = true
  await page.getByRole('button', { name: 'Retry', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Case unavailable' })).toBeVisible()
})

test('live Administrator, Investigator and Reviewer complete the case lifecycle', async ({ page, browser }) => {
  test.skip(!process.env.FORENSIX_TEST_ADMIN_PASSWORD, 'Requires an isolated live deployment')
  test.setTimeout(90000)
  await page.goto('/cases')
  await signIn(page, process.env.FORENSIX_TEST_ADMIN_USERNAME ?? '', process.env.FORENSIX_TEST_ADMIN_PASSWORD ?? '')
  await expect(page.getByRole('heading', { name: 'Cases', exact: true })).toBeVisible()
  const inv = await provisionInvestigator(page, browser, 'INVESTIGATOR')
  const review = await provisionInvestigator(page, browser, 'REVIEWER')
  const title = `Synthetic browser case ${randomUUID().slice(0, 8)}`
  const screens = process.env.FORENSIX_CASE_SCREENSHOTS
  try {
    const caseRoute = await createCase(page, title, 'Private synthetic description')
    await expect(page.getByText('Private synthetic description')).toHaveCount(0)
    await expect(page.getByRole('tab', { name: 'Notes' })).toHaveCount(0)

    await inv.page.goto(caseRoute)
    await expect(inv.page.getByRole('heading', { name: 'Case unavailable' })).toBeVisible()
    await expect(inv.page.getByText(title)).toHaveCount(0)
    await inv.page.goto('/dashboard')
    await expect(inv.page.getByRole('region', { name: 'Investigation workspace' })).toContainText('No visible cases')

    await page.getByRole('tab', { name: 'Members' }).click()
    for (const person of [inv, review]) {
      await page.getByRole('button', { name: 'Assign member' }).click()
      const dialog = page.getByRole('dialog', { name: 'Assign member' })
      await dialog.getByLabel('Search eligible users').fill(person.display)
      await dialog.getByLabel('Eligible member', { exact: true }).selectOption(person.id, { timeout: 7000 })
      await dialog.getByRole('button', { name: 'Assign member' }).click()
      await expect(dialog).toBeHidden()
      await expect(page.getByRole('row').filter({ hasText: person.display })).toBeVisible()
    }
    await page.getByRole('button', { name: 'Replace lead' }).click()
    const lead = page.getByRole('dialog', { name: 'Replace lead' })
    await lead.getByLabel('Lead investigator', { exact: true }).selectOption(inv.id, { timeout: 7000 })
    await lead.getByRole('button', { name: 'Replace lead' }).click()
    await expect(lead).toBeHidden()
    await expect(page.getByRole('row').filter({ hasText: inv.display })).toContainText('Lead')
    if (screens) await page.screenshot({ path: path.join(screens, 'members.png') })

    const ownRoute = await createCase(inv.page, 'Synthetic investigator-owned case', 'Investigator draft')
    expect(ownRoute).not.toBe(caseRoute)
    await inv.page.goto('/dashboard')
    const counts = inv.page.getByText('Visible cases', { exact: true }).locator('..')
    await expect(counts).toContainText('2')
    await inv.page.goto(caseRoute)
    await expect(inv.page.getByText('Private synthetic description')).toBeVisible()
    if (screens) await inv.page.screenshot({ path: path.join(screens, 'case-workspace.png') })
    const sidebar = inv.page.getByRole('navigation', { name: 'Primary' })
    await sidebar.getByRole('link', { name: 'File Explorer', exact: true }).click()
    await inv.page.reload()
    await expect(inv.page.getByRole('heading', { name: 'File Explorer' })).toBeVisible()
    await expect(inv.page.getByText('No evidence is available in this case.')).toBeVisible()

    await inv.page.goto(caseRoute)
    await inv.page.getByRole('tab', { name: 'Notes' }).click()
    await inv.page.getByRole('button', { name: 'Add note' }).click()
    let note = inv.page.getByRole('dialog', { name: 'Add note' })
    await note.getByLabel('Note', { exact: true }).fill('<script>synthetic plain text</script>')
    await note.getByRole('button', { name: 'Save note' }).click()
    await expect(note).toBeHidden()
    await expect(inv.page.getByText('<script>synthetic plain text</script>', { exact: true })).toBeVisible()
    await inv.page.getByRole('button', { name: 'Edit note' }).click()
    note = inv.page.getByRole('dialog', { name: 'Edit note' })
    await note.getByLabel('Note', { exact: true }).fill('Revised synthetic note')
    await note.getByRole('button', { name: 'Save note' }).click()
    await expect(note).toBeHidden()
    await inv.page.getByRole('button', { name: 'View revisions' }).click()
    const history = inv.page.getByRole('dialog', { name: 'Note revisions' })
    await expect(history.getByText('<script>synthetic plain text</script>')).toBeVisible()
    await history.getByRole('button', { name: 'Close dialog' }).click()
    if (screens) await inv.page.screenshot({ path: path.join(screens, 'notes.png') })

    await move(inv.page, 'Start analysis')
    await move(inv.page, 'Submit for review')
    await review.page.goto(caseRoute)
    await move(review.page, 'Return to analysis', 'Please verify the synthetic description.')
    await inv.page.reload()
    await move(inv.page, 'Submit for review')
    await review.page.reload()
    await move(review.page, 'Close case', 'Case workflow is complete for testing.')
    await page.goto(caseRoute)
    await move(page, 'Reopen case', 'Synthetic case requires another review.')
    await inv.page.reload()
    await move(inv.page, 'Submit for review')
    await review.page.reload()
    await move(review.page, 'Close case', 'Case workflow has been rechecked.')

    // Use the investigator's open case to verify that a live membership revocation clears context.
    await page.goto(ownRoute)
    await page.getByRole('tab', { name: 'Members' }).click()
    await page.getByRole('row').filter({ hasText: inv.display }).getByRole('button', { name: 'Revoke' }).click()
    await page.getByRole('dialog', { name: 'Revoke membership' }).getByRole('button', { name: 'Revoke membership' }).click()
    await expect(page.getByRole('row').filter({ hasText: inv.display })).toContainText('Revoked')
    await inv.page.goto(ownRoute)
    await expect(inv.page.getByRole('heading', { name: 'Case unavailable' })).toBeVisible()

    await page.goto(caseRoute)
    await move(page, 'Archive case', 'Archive the completed synthetic workflow.')
    await page.getByRole('tab', { name: 'Activity' }).click()
    await expect(page.getByText('Case archived', { exact: true })).toBeVisible()
    await expect(page.getByText('Please verify the synthetic description.')).toHaveCount(0)
    if (screens) await page.screenshot({ path: path.join(screens, 'activity.png') })
    await review.page.goto(caseRoute)
    await expect(review.page.getByRole('heading', { name: title })).toBeVisible()
    await review.page.locator('summary').filter({ hasText: 'Reviewer' }).click()
    await review.page.getByRole('button', { name: 'Sign out', exact: true }).click()
    await expect(review.page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
    await expect(review.page.getByText(title)).toHaveCount(0)
  } finally {
    await inv.context.close()
    await review.context.close()
  }
})

test('live evidence import, integrity verification and signed custody export', async ({ page, browser }, testInfo) => {
  test.skip(!process.env.FORENSIX_TEST_ADMIN_PASSWORD, 'Requires an isolated live deployment')
  test.setTimeout(90000)
  await page.goto('/dashboard')
  await signIn(page, process.env.FORENSIX_TEST_ADMIN_USERNAME ?? '', process.env.FORENSIX_TEST_ADMIN_PASSWORD ?? '')
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
  const investigator = await provisionInvestigator(page, browser, 'INVESTIGATOR')
  const workflow = investigator.page
  try {
    const caseRoute = await createCase(workflow, `Synthetic intake ${randomUUID()}`, 'Browser integrity verification')
    await workflow.goto(`${caseRoute}/evidence`)
    await workflow.getByRole('button', { name: 'Import evidence' }).click()
    const dialog = workflow.getByRole('dialog', { name: 'Import evidence' })
    await dialog.getByLabel('Evidence files').setInputFiles({
      name: 'reference.dd', mimeType: 'application/octet-stream', buffer: Buffer.from('abc'),
    })
    await dialog.getByLabel('Source information').fill('Synthetic Playwright fixture')
    await dialog.getByRole('button', { name: 'Preserve evidence' }).click()
    await expect(dialog).toBeHidden()
    await expect(workflow.getByText('1 preserved · 3 B total')).toBeVisible()
    await workflow.getByRole('button', { name: /reference.dd/ }).click()
    await expect(workflow.getByText('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')).toBeVisible()
    await workflow.getByRole('button', { name: 'Verify integrity' }).click()
    await expect(workflow.locator('summary').filter({ hasText: /^Verified ·/ })).toBeVisible()
    const screens = process.env.FORENSIX_CASE_SCREENSHOTS
    if (screens) await workflow.screenshot({ path: path.join(screens, 'evidence.png') })
    await workflow.getByRole('link', { name: 'View associated custody records' }).click()
    await expect(workflow.getByRole('heading', { name: 'Chain of Custody' })).toBeVisible()
    await expect(workflow.getByText('Evidence integrity checked', { exact: false })).toBeVisible()
    await workflow.getByRole('button', { name: 'Verify chain' }).click()
    await expect(workflow.getByRole('status').filter({ hasText: 'Structurally valid' })).toBeVisible()
    await workflow.getByRole('button', { name: 'Create signed checkpoint' }).click()
    await workflow.getByRole('button', { name: 'Verify checkpoint', exact: true }).click()
    await expect(workflow.getByRole('status').filter({ hasText: 'Checkpoint verified' })).toBeVisible()
    const downloading = workflow.waitForEvent('download')
    await workflow.getByRole('button', { name: 'Export checkpoint' }).click()
    const checkpoint = testInfo.outputPath('checkpoint.json')
    await (await downloading).saveAs(checkpoint)
    await workflow.getByLabel('Saved checkpoint').setInputFiles(checkpoint)
    await workflow.getByRole('button', { name: 'Verify saved checkpoint' }).click()
    await expect(workflow.getByRole('status').filter({ hasText: 'Against saved checkpoint · Checkpoint verified' })).toBeVisible()
    if (screens) await workflow.screenshot({ path: path.join(screens, 'custody.png') })
  } finally {
    await investigator.context.close()
  }
})

test('live worker indexes evidence and File Explorer previews the original text safely', async ({ page, browser }) => {
  test.skip(!process.env.FORENSIX_TEST_ADMIN_PASSWORD, 'Requires an isolated live deployment')
  test.setTimeout(90000)
  await page.goto('/dashboard')
  await signIn(page, process.env.FORENSIX_TEST_ADMIN_USERNAME ?? '', process.env.FORENSIX_TEST_ADMIN_PASSWORD ?? '')
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
  const investigator = await provisionInvestigator(page, browser, 'INVESTIGATOR')
  const workflow = investigator.page
  try {
    const route = await createCase(workflow, `Synthetic file index ${randomUUID()}`, 'File Explorer workflow')
    await workflow.goto(`${route}/evidence`)
    await workflow.getByRole('button', { name: 'Import evidence' }).click()
    const dialog = workflow.getByRole('dialog', { name: 'Import evidence' })
    await dialog.getByLabel('Evidence type').selectOption('FILE')
    await dialog.getByLabel('Evidence files').setInputFiles({
      name: 'hello.txt', mimeType: 'text/plain', buffer: Buffer.from('<b>ForensiX fixture</b>'),
    })
    await dialog.getByRole('button', { name: 'Preserve evidence' }).click()
    await expect(dialog).toBeHidden()
    await workflow.goto(`${route}/files`)
    await workflow.getByRole('button', { name: 'Start filesystem analysis' }).click()
    await expect(workflow.getByRole('heading', { name: 'Indexed evidence · Completed' })).toBeVisible({ timeout: 25000 })
    await workflow.getByRole('button', { name: 'hello.txt', exact: true }).click()
    await workflow.getByRole('button', { name: 'Hex preview', exact: true }).click()
    await expect(workflow.locator('pre')).toContainText('3c 62 3e')
    await workflow.getByRole('button', { name: 'Text preview', exact: true }).click()
    await expect(workflow.locator('pre')).toHaveText('<b>ForensiX fixture</b>')
    await expect(workflow.locator('pre b')).toHaveCount(0)
    const screens = process.env.FORENSIX_CASE_SCREENSHOTS
    if (screens) await workflow.screenshot({ path: path.join(screens, 'file-explorer.png') })
  } finally {
    await investigator.context.close()
  }
})

test('live examination modules recover, carve, classify and scan real evidence', async ({ page, browser }, testInfo) => {
  const image = process.env.FORENSIX_RECOVERY_IMAGE
  test.skip(!process.env.FORENSIX_TEST_ADMIN_PASSWORD || !image, 'Requires a live deployment and the synthetic FAT32 fixture')
  test.setTimeout(120000)
  await page.goto('/detection-sets')
  await signIn(page, process.env.FORENSIX_TEST_ADMIN_USERNAME ?? '', process.env.FORENSIX_TEST_ADMIN_PASSWORD ?? '')
  const suffix = randomUUID().slice(0, 8)
  const hashName = `Known source ${suffix}`
  const yaraName = `Harmless rule ${suffix}`
  async function register(kind: string, name: string, content: string) {
    await page.getByLabel('Set type').selectOption(kind)
    await page.getByLabel('Set name', { exact: true }).fill(name)
    await page.getByLabel('Version', { exact: true }).fill('1')
    await page.getByLabel('Source and provenance').fill('Synthetic browser fixture')
    await page.getByLabel('Input content').fill(content)
    await page.getByRole('button', { name: 'Validate and import' }).click()
    await expect(page.getByRole('status').filter({ hasText: `${name} · Version 1 imported` })).toBeVisible()
  }

  const { createHash } = await import('node:crypto')
  await register('KNOWN_GOOD', hashName, createHash('sha256').update('ForensiX reference contents\n').digest('hex'))
  await register('YARA', yaraName, 'rule harmless_reference { strings: $indicator = "ForensiX reference contents" condition: $indicator }')
  const investigator = await provisionInvestigator(page, browser, 'INVESTIGATOR')
  const workflow = investigator.page
  try {
    const route = await createCase(workflow, `Examination ${suffix}`, 'Synthetic recovery and detection')
    await workflow.goto(`${route}/evidence`)
    await workflow.getByRole('button', { name: 'Import evidence' }).click()
    const dialog = workflow.getByRole('dialog', { name: 'Import evidence' })
    await dialog.getByLabel('Evidence files').setInputFiles(image ?? '')
    await dialog.getByRole('button', { name: 'Preserve evidence' }).click()
    await expect(dialog).toBeHidden({ timeout: 40000 })
    await workflow.goto(`${route}/files`)
    await workflow.getByRole('button', { name: 'Start filesystem analysis' }).click()
    await expect(workflow.getByRole('heading', { name: 'Indexed evidence · Completed' })).toBeVisible({ timeout: 25000 })
    await workflow.getByRole('button', { name: /emoved.txt/i }).click()
    await expect(workflow.getByRole('link', { name: 'Open Deleted Files to request recovery' })).toBeVisible()
    for (const [module, action, result] of [
      ['deleted-files', 'Recover selected files', 'Recovered'],
      ['carving', 'Start carving', 'Structure validated'],
      ['signatures', 'Start signature scan', 'Match'],
      ['hashes', 'Start hash analysis', 'Known good'],
      ['yara', 'Start YARA scan', 'Match'],
    ]) {
      await workflow.goto(`${route}/${module}`)
      if (module === 'deleted-files') await workflow.getByRole('checkbox', { name: /emoved.txt/i }).check()
      if (module === 'hashes' || module === 'yara') await workflow.getByRole('checkbox', { name: new RegExp(module === 'hashes' ? hashName : yaraName) }).check()
      await workflow.getByRole('button', { name: action }).click()
      await expect(workflow.getByRole('heading', { name: /Results · Completed/ })).toBeVisible({ timeout: 25000 })
      const match = workflow.locator('article').filter({ hasText: result }).first()
      await expect(match).toBeVisible()
      const findingLink = match.getByRole('link', { name: 'Add to Findings' })
      await expect(findingLink).toHaveAttribute('href', /findings\?source=EXAMINATION/)
      const findingRoute = await findingLink.getAttribute('href')
      const source = new URL(findingRoute ?? '', origin).searchParams
      const resolved = await protectedPost(workflow, `${route}/findings/resolve`, {
        source: source.get('source'), id: source.get('id'),
      })
      expect(resolved.status()).toBe(200)
      if (module === 'deleted-files' || module === 'carving') {
        const downloadEvent = workflow.waitForEvent('download')
        await workflow.getByRole('button', { name: 'Export derivative' }).first().click()
        const transfer = await downloadEvent
        expect(transfer.suggestedFilename()).toMatch(/^forensix-.*\.bin$/)
        await transfer.saveAs(testInfo.outputPath(`${module}.bin`))
      }
      const screens = process.env.FORENSIX_CASE_SCREENSHOTS
      if (screens) await workflow.screenshot({ path: path.join(screens, `${module}.png`) })
    }
  } finally {
    await investigator.context.close()
  }
})

test('live Artifacts, Search and Timeline use indexed browser evidence', async ({ page, browser }) => {
  const history = process.env.FORENSIX_CHROME_FIXTURE
  test.skip(!process.env.FORENSIX_TEST_ADMIN_PASSWORD || !history, 'Requires the isolated live deployment and browser DB fixture')
  test.setTimeout(90000)
  await page.goto('/dashboard')
  await signIn(page, process.env.FORENSIX_TEST_ADMIN_USERNAME ?? '', process.env.FORENSIX_TEST_ADMIN_PASSWORD ?? '')
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
  const investigator = await provisionInvestigator(page, browser, 'INVESTIGATOR')
  const workflow = investigator.page
  const screens = process.env.FORENSIX_CASE_SCREENSHOTS
  try {
    const route = await createCase(workflow, `Investigation ${randomUUID()}`, 'Synthetic browser investigation')
    await workflow.goto(`${route}/evidence`)
    await workflow.getByRole('button', { name: 'Import evidence' }).click()
    let dialog = workflow.getByRole('dialog', { name: 'Import evidence' })
    await dialog.getByLabel('Evidence type').selectOption('FILE')
    await dialog.getByLabel('Evidence files').setInputFiles(history ?? '')
    await dialog.getByRole('button', { name: 'Preserve evidence' }).click()
    await expect(dialog).toBeHidden()
    await workflow.getByRole('button', { name: 'Import evidence' }).click()
    dialog = workflow.getByRole('dialog', { name: 'Import evidence' })
    await dialog.getByLabel('Evidence type').selectOption('FILE')
    await dialog.getByLabel('Evidence files').setInputFiles({
      name: 'observations.txt', mimeType: 'text/plain', buffer: Buffer.from('Search the cobalt-needle fixture.'),
    })
    await dialog.getByRole('button', { name: 'Preserve evidence' }).click()
    await expect(dialog).toBeHidden()
    await workflow.goto(`${route}/files`)
    for (const file of ['History', 'observations.txt']) {
      await workflow.getByRole('combobox', { name: 'Evidence', exact: true }).selectOption({ label: file === 'History' ? 'EV-1 · History' : 'EV-2 · observations.txt' })
      await workflow.getByRole('button', { name: 'Start filesystem analysis' }).click()
      await expect(workflow.getByRole('heading', { name: 'Indexed evidence · Completed' })).toBeVisible({ timeout: 25000 })
    }
    await workflow.goto(`${route}/artifacts`)
    await workflow.getByRole('combobox', { name: 'Evidence', exact: true }).selectOption({ label: 'History' })
    await workflow.getByRole('button', { name: 'Extract artifacts' }).click()
    const visit = workflow.getByRole('row').filter({ hasText: 'Browser visit' }).first()
    await expect(visit).toBeVisible({ timeout: 25000 })
    await visit.getByRole('button').click()
    await expect(workflow.getByRole('link', { name: 'Inspect source file' })).toBeVisible()
    await expect(visit.getByRole('link')).toHaveCount(0)
    await expect(workflow.getByRole('link', { name: 'Add to Findings' })).toHaveAttribute('href', /source=ARTIFACT/)
    if (screens) await workflow.screenshot({ path: path.join(screens, 'artifacts.png') })
    await workflow.goto(`${route}/search`)
    await workflow.getByRole('combobox', { name: 'Evidence', exact: true }).selectOption({ label: 'observations.txt' })
    await workflow.getByLabel('Content query').fill('cobalt-needle')
    await workflow.getByRole('button', { name: 'Start content search' }).click()
    const match = workflow.getByRole('button', { name: 'cobalt-needle', exact: true })
    await expect(match).toBeVisible({ timeout: 25000 })
    await match.click()
    await expect(workflow.getByText('Search the cobalt-needle fixture.', { exact: true })).toBeVisible()
    if (screens) await workflow.screenshot({ path: path.join(screens, 'search.png') })
    await workflow.getByRole('link', { name: 'Add to Findings' }).click()
    await expect(workflow.getByRole('button', { name: 'Create finding with source' })).toBeVisible()
    await workflow.goto(`${route}/timeline`)
    await workflow.getByLabel('Source category').selectOption('BROWSER')
    await workflow.getByRole('button', { name: 'Apply timeline filters' }).click()
    await expect(workflow.getByRole('row').filter({ hasText: /Browser visit/ })).toBeVisible({ timeout: 15000 })
    await expect(workflow.getByRole('link', { name: 'Inspect artifact' }).first()).toBeVisible()
    const eventLink = workflow.getByRole('link', { name: 'Add to Findings' }).first()
    const eventSource = new URL(await eventLink.getAttribute('href') ?? '', origin).searchParams
    expect((await protectedPost(workflow, `${route}/findings/resolve`, {
      source: eventSource.get('source'), id: eventSource.get('id'), event_type: eventSource.get('event'),
    })).status()).toBe(200)
    if (screens) await workflow.screenshot({ path: path.join(screens, 'timeline.png') })
    await workflow.getByLabel('Timeline view').selectOption('INVESTIGATION')
    await workflow.getByRole('button', { name: 'Apply timeline filters' }).click()
    await workflow.getByRole('button', { name: 'Inspect analysis job' }).first().click()
    await expect(workflow.getByRole('heading', { name: 'Analysis job', exact: true })).toBeVisible()
  } finally {
    await investigator.context.close()
  }
})

test('live investigator and reviewer publish and download a verified examination report', async ({ page, browser }, testInfo) => {
  test.skip(!process.env.FORENSIX_TEST_ADMIN_PASSWORD, 'Requires an isolated live deployment')
  test.setTimeout(120000)
  await page.goto('/dashboard')
  await signIn(page, process.env.FORENSIX_TEST_ADMIN_USERNAME ?? '', process.env.FORENSIX_TEST_ADMIN_PASSWORD ?? '')
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
  const investigator = await provisionInvestigator(page, browser, 'INVESTIGATOR')
  const reviewer = await provisionInvestigator(page, browser, 'REVIEWER')
  const workflow = investigator.page
  try {
    const route = await createCase(workflow, `Synthetic examination ${randomUUID()}`, 'Reporting ground truth')
    expect((await protectedPost(page, `${route}/members`, { user_id: reviewer.id })).status()).toBe(201)
    await workflow.goto(`${route}/evidence`)
    await workflow.getByRole('button', { name: 'Import evidence' }).click()
    const dialog = workflow.getByRole('dialog', { name: 'Import evidence' })
    const longName = `forensic-fixture-${'longfilename'.repeat(10)}.txt`
    await dialog.getByLabel('Evidence type').selectOption('FILE')
    await dialog.getByLabel('Evidence files').setInputFiles({
      name: longName, mimeType: 'text/plain', buffer: Buffer.from('abc'),
    })
    await dialog.getByRole('button', { name: 'Preserve evidence' }).click()
    await expect(dialog).toBeHidden()
    await workflow.goto(`${route}/files`)
    await workflow.getByRole('button', { name: 'Start filesystem analysis' }).click()
    await expect(workflow.getByRole('heading', { name: 'Indexed evidence · Completed' })).toBeVisible({ timeout: 25000 })
    await workflow.getByRole('button', { name: longName, exact: true }).click()
    await workflow.getByRole('link', { name: 'Add to Findings' }).click()
    await workflow.getByRole('button', { name: 'Create finding with source' }).click()
    await workflow.getByLabel('Title', { exact: true }).fill('Confirmed synthetic observation')
    await workflow.getByLabel('Observation', { exact: true }).fill('Observed the known three-byte fixture in the logical file index. <img src="https://invalid.example/report">')
    await workflow.getByLabel('Investigator interpretation').fill('Fixture data is consistent with the documented test input.')
    await workflow.getByRole('combobox', { name: 'Severity', exact: true }).last().selectOption('HIGH')
    await workflow.getByRole('button', { name: 'Save finding' }).click()
    await workflow.getByRole('button', { name: 'Submit finding for review' }).click()
    const link = new URL(workflow.url()).search
    await reviewer.page.goto(`${route}/findings${link}`)
    await reviewer.page.getByRole('combobox', { name: 'Review outcome' }).selectOption('CONFIRM')
    await reviewer.page.getByLabel('Reviewer comment').fill('Checked against the indexed fixture and its baseline.')
    await reviewer.page.getByRole('button', { name: 'Record review' }).click()
    await expect(reviewer.page.getByText('Confirmed · High · Revision 3')).toBeVisible()
    const screenshots = process.env.FORENSIX_CASE_SCREENSHOTS
    if (screenshots) await reviewer.page.screenshot({ path: path.join(screenshots, 'findings.png'), fullPage: true })
    await reviewer.page.getByRole('link', { name: longName }).click()
    await expect(reviewer.page.getByRole('heading', { name: longName })).toBeVisible()
    await workflow.goto(`${route}/custody`)
    await workflow.getByRole('button', { name: 'Create signed checkpoint' }).click()
    await expect(workflow.getByRole('button', { name: 'Verify checkpoint', exact: true })).toBeVisible()
    await workflow.goto(`${route}/reports`)
    await workflow.getByLabel('Report title').fill('Synthetic examination report')
    await workflow.getByLabel('Examination scope').fill('Logical file index, verified acquisition, signed custody and investigator assessment.')
    await workflow.getByLabel('Executive summary').fill('The indexed fixture contained three bytes.')
    await workflow.getByLabel('Conclusion').fill('The known fixture matched its SHA-256 acquisition baseline.')
    await workflow.getByLabel('Confirmed synthetic observation · Confirmed · Revision 3').check()
    await workflow.getByRole('combobox', { name: 'Report mode' }).selectOption('FINAL')
    await workflow.getByRole('button', { name: 'Generate report' }).click()
    await expect(workflow.getByText('Final verification passed')).toBeVisible({ timeout: 45000 })
    await workflow.getByRole('button', { name: 'Verify stored report' }).click()
    await expect(workflow.getByText('Snapshot matches · HTML matches · PDF matches')).toBeVisible()
    if (screenshots) await workflow.screenshot({ path: path.join(screenshots, 'reports.png'), fullPage: true })
    for (const format of ['HTML', 'PDF']) {
      const download = workflow.waitForEvent('download')
      await workflow.getByRole('button', { name: `Download ${format}` }).click()
      const filename = `synthetic-examination.${format.toLowerCase()}`
      await (await download).saveAs(screenshots ? path.join(screenshots, filename) : testInfo.outputPath(filename))
    }
    await reviewer.page.goto(`${route}/reports`)
    await expect(reviewer.page.getByRole('button', { name: 'Version 1 · Synthetic examination report' })).toBeVisible()
    await expect(reviewer.page.getByRole('button', { name: 'Generate report' })).toHaveCount(0)
    await workflow.goto(route)
    const summary = workflow.getByRole('region', { name: 'Investigation summary' })
    await expect(summary.getByRole('link', { name: 'Generated reports' })).toBeVisible()
    await expect(summary.getByText('1', { exact: true }).first()).toBeVisible()
  } finally {
    await reviewer.context.close()
    await investigator.context.close()
  }
})
