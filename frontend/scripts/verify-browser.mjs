// Run with both local services active, or pass "offline" with the API stopped.
import { chromium, expect } from '@playwright/test'
import { mkdir } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'

const expected = process.argv[2] ?? 'connected'
if (!['connected', 'offline'].includes(expected)) throw new Error('Expected connected or offline')
const reportDir = fileURLToPath(new URL('../../reports/', import.meta.url))
await mkdir(reportDir, { recursive: true })
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL ?? 'chrome', headless: true })

try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1100 } })
  const errors = []
  page.on('pageerror', error => errors.push(error.message))
  await page.goto(process.env.FRONTEND_URL ?? 'http://127.0.0.1:5173')
  const status = page.getByRole('region', { name: 'Backend connection' }).getByRole('status')
  await expect(status).toContainText(expected === 'connected' ? 'Connected' : 'Offline', { timeout: 12_000 })
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Dashboard')
  await expect(page.getByRole('link', { name: 'Human review', exact: true })).toBeVisible()
  await page.screenshot({ path: `${reportDir}/dashboard-${expected}.png`, fullPage: true })
  await page.getByRole('link', { name: 'System status', exact: true }).click()
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('System status')
  await expect(status).toContainText(expected === 'connected' ? 'Connected' : 'Offline')
  await page.getByRole('button', { name: 'Check again' }).click()
  await expect(status).toContainText(expected === 'connected' ? 'Connected' : 'Offline')
  await page.getByRole('link', { name: 'Dashboard', exact: true }).click()
  await page.setViewportSize({ width: 390, height: 844 })
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
  await page.screenshot({ path: `${reportDir}/mobile-${expected}.png`, fullPage: true })
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
  expect(errors).toEqual([])

  // Hold only the next probe to verify the visible in-flight state deterministically.
  await page.route('**/api/health', async route => {
    await new Promise(resolve => setTimeout(resolve, 800))
    await route.continue()
  })
  await page.getByRole('button', { name: 'Check again' }).click()
  await expect(status).toContainText('Checking connection')
  await expect(page.getByRole('button', { name: 'Checking…' })).toBeDisabled()
  await expect(status).toContainText(expected === 'connected' ? 'Connected' : 'Offline', { timeout: 12_000 })
  console.log(`Browser PASS: ${expected}, navigation, retry, loading, mobile overflow, no page errors`)
} finally {
  await browser.close()
}
