import process from 'node:process'
import { defineConfig } from '@playwright/test'

const externalUrl = process.env.FORENSIX_TEST_URL
const baseURL = externalUrl ?? 'http://127.0.0.1:3100'

export default defineConfig({
  testDir: './tests',
  use: {
    baseURL,
    browserName: 'chromium',
    viewport: { width: 1440, height: 900 },
    timezoneId: 'Asia/Karachi',
    trace: 'retain-on-failure',
    launchOptions: { executablePath: process.env.FORENSIX_CHROME_PATH },
  },
  webServer: externalUrl ? undefined : {
    command: 'npm run dev -- --port 3100',
    url: baseURL,
    reuseExistingServer: false,
  },
})
