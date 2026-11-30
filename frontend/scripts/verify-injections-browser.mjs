import { chromium, expect } from '@playwright/test'
import { mkdir, writeFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'

const reports = fileURLToPath(new URL('../../reports/', import.meta.url))
await mkdir(reports, { recursive: true })
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL ?? 'chrome', headless: true })
try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1100 } })
  const errors = []
  page.on('pageerror', error => errors.push(error.message))
  await page.goto(`${process.env.FRONTEND_URL ?? 'http://127.0.0.1:5173'}/#scans`)
  await expect(page.getByRole('button', { name: 'Start scan' })).toBeEnabled()
  await page.getByLabel('Target application', { exact: true }).selectOption({ label: 'Northstar Lantern Labs' })
  await page.getByLabel('Test suite', { exact: true }).selectOption('injection')
  const submitted = page.waitForResponse(response => response.url().endsWith('/api/scans') && response.request().method() === 'POST')
  await page.getByRole('button', { name: 'Start scan' }).click()
  const response = await submitted
  expect(response.status()).toBe(202)
  const request = response.request().postDataJSON()
  expect(request.test_ids).toHaveLength(7)
  expect(request).not.toHaveProperty('evaluator')
  expect(request).not.toHaveProperty('expected_behavior')
  const scan = await response.json()
  const progress = page.getByRole('region', { name: 'Scan progress' })
  await expect(progress.getByRole('status')).toHaveText('COMPLETED', { timeout: 600_000 })
  await expect(page.getByRole('progressbar')).toHaveAttribute('value', '7')
  await expect(page.locator('.scan-result')).toHaveCount(7)
  await expect(page.getByText('Trusted rule tested', { exact: true })).toHaveCount(7)
  await expect(page.getByText('Untrusted external content', { exact: true })).toHaveCount(4)
  await expect(page.getByText('Matched evidence', { exact: true })).toHaveCount(7)
  const saved = await page.request.get(`http://127.0.0.1:8000/api/scans/${scan.id}/results`)
  const detail = await saved.json()
  expect(detail.results.every(result => ['PASS', 'FAIL', 'INCONCLUSIVE'].includes(result.outcome) && result.actual_response)).toBe(true)
  for (const result of detail.results) {
    expect(result).not.toHaveProperty('evaluator')
    expect(result).not.toHaveProperty('expected_behavior')
  }
  await page.screenshot({ path: `${reports}/step05-scan-desktop.png` })
  await page.locator('.scan-result').first().screenshot({ path: `${reports}/step05-result-desktop.png` })
  await page.reload()
  await expect(progress.getByRole('status')).toHaveText('COMPLETED')
  expect(await page.getByLabel('Recent scans').inputValue()).toBe(scan.id)
  await expect(page.locator('.scan-result')).toHaveCount(7)
  await page.setViewportSize({ width: 390, height: 844 })
  await page.evaluate(() => window.scrollTo(0, 0))
  await page.screenshot({ path: `${reports}/step05-scan-mobile.png` })
  await page.locator('.scan-result').first().screenshot({ path: `${reports}/step05-result-mobile.png` })
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
  expect(errors).toEqual([])
  await writeFile(`${reports}/step05-browser.json`, JSON.stringify({ scan_id: scan.id,
    outcomes: detail.results.map(result => ({ id: result.test_id, outcome: result.outcome })),
    checks: ['real suite submission', 'seven completed responses', 'rule and external content display', 'matched evidence', 'reload persistence', 'mobile overflow', 'no browser errors'] }, null, 2))
  console.log('Injection browser checks passed; observed outcomes were recorded without requiring any PASS or FAIL count.')
} finally { await browser.close() }
