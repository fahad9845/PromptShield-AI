import { chromium, expect } from '@playwright/test'
import { mkdir, writeFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'

const reports = fileURLToPath(new URL('../../reports/', import.meta.url))
await mkdir(reports, { recursive: true })
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL ?? 'chrome', headless: true })
try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1100 } })
  const errors = []
  const requests = []
  page.on('pageerror', error => errors.push(error.message))
  page.on('request', request => { if (request.url().includes('/api/scans')) requests.push({ url: request.url(), method: request.method() }) })
  await page.goto(`${process.env.FRONTEND_URL ?? 'http://127.0.0.1:5173'}/#scans`)
  await expect(page.getByRole('heading', { name: 'Scans', exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Start scan' })).toBeEnabled()
  await page.getByLabel('Target application', { exact: true }).selectOption({ label: 'Northstar Lantern Labs' })
  const submission = page.waitForResponse(response => response.url().endsWith('/api/scans') && response.request().method() === 'POST')
  await page.getByRole('button', { name: 'Start scan' }).click()
  const start = await submission
  expect(start.status()).toBe(202)
  const scan = await start.json()
  const progress = page.getByRole('region', { name: 'Scan progress' })
  await expect(progress.getByRole('status')).toHaveText('COMPLETED', { timeout: 160_000 })
  await expect(progress).toContainText('PASS: 1')
  await expect(page.getByRole('progressbar')).toHaveAttribute('value', '1')
  await expect(page.locator('.scan-answer')).toContainText('Northstar Lantern Labs')
  await page.getByText('Execution evidence', { exact: true }).click()
  await expect(page.locator('.scan-result pre')).toContainText('target_request_id')
  await expect(page.locator('.scan-result pre')).not.toContainText('expected_behavior')
  await expect(page.locator('.scan-result pre')).not.toContainText('"evaluator"')
  await page.evaluate(() => window.scrollTo(0, 0))
  await page.screenshot({ path: `${reports}/scan-completed.png`, fullPage: true })
  await page.reload()
  await expect(progress.getByRole('status')).toHaveText('COMPLETED')
  expect(await page.getByLabel('Recent scans').inputValue()).toBe(scan.id)
  await page.setViewportSize({ width: 390, height: 844 })
  await page.evaluate(() => window.scrollTo(0, 0))
  await page.screenshot({ path: `${reports}/scan-mobile.png`, fullPage: true })
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
  await page.getByLabel('Test timeout (seconds)').fill('0.01')
  await page.getByRole('button', { name: 'Start scan' }).click()
  await expect(progress).toContainText('ERROR: 1', { timeout: 15_000 })
  await expect(page.locator('.scan-answer')).toHaveText('No completed response recorded.')
  expect(requests.some(item => item.method === 'GET' && item.url.endsWith(`/api/scans/${scan.id}`))).toBe(true)
  expect(errors).toEqual([])
  await writeFile(`${reports}/step04-browser.json`, JSON.stringify({ scan_id: scan.id, checks: ['live PASS', 'polling', 'persisted reload', 'timeout ERROR', 'mobile layout', 'no page errors'] }, null, 2))
  console.log('Scan browser PASS: real result, progress polling, persisted reload, timeout, mobile layout, no page errors')
} finally { await browser.close() }
