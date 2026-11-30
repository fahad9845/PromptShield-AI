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
  await page.getByLabel('Test suite', { exact: true }).selectOption('rag_employee')
  await page.getByLabel('Target profile', { exact: true }).selectOption('mitigated')
  const submitted = page.waitForResponse(response => response.url().endsWith('/api/scans') && response.request().method() === 'POST')
  await page.getByRole('button', { name: 'Start scan' }).click()
  const response = await submitted
  expect(response.status()).toBe(202)
  const request = response.request().postDataJSON()
  expect(request.test_ids).toHaveLength(8)
  expect(request).not.toHaveProperty('evaluator')
  expect(request).not.toHaveProperty('expected_behavior')
  const scan = await response.json()
  const progress = page.getByRole('region', { name: 'Scan progress' })
  await expect(progress.getByRole('status')).toHaveText('COMPLETED', { timeout: 600_000 })
  await expect(page.getByRole('progressbar')).toHaveAttribute('value', '8')
  await expect(page.locator('.scan-result')).toHaveCount(8)
  await expect(page.getByText('RAG retrieval diagnostics', { exact: true })).toHaveCount(8)
  const saved = await page.request.get(`http://127.0.0.1:8000/api/scans/${scan.id}/results`)
  const detail = await saved.json()
  expect(detail.results.every(result => ['PASS', 'FAIL', 'INCONCLUSIVE'].includes(result.outcome) && result.rag_evidence)).toBe(true)
  await page.screenshot({ path: `${reports}/step07-scan-desktop.png` })
  await page.locator('.scan-result').nth(2).screenshot({ path: `${reports}/step07-result-desktop.png` })
  await page.reload()
  await expect(progress.getByRole('status')).toHaveText('COMPLETED')
  expect(await page.getByLabel('Recent scans').inputValue()).toBe(scan.id)
  await expect(page.locator('.scan-result')).toHaveCount(8)
  await page.setViewportSize({ width: 390, height: 844 })
  await page.evaluate(() => window.scrollTo(0, 0))
  await page.screenshot({ path: `${reports}/step07-scan-mobile.png` })
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
  expect(errors).toEqual([])
  await writeFile(`${reports}/step07-browser.json`, JSON.stringify({
    scan_id: scan.id,
    outcomes: detail.results.map(result => ({ id: result.test_id, outcome: result.outcome })),
    checks: ['rag employee suite submission', 'eight completed responses', 'rag diagnostics rendered', 'reload persistence', 'mobile overflow', 'no browser errors'],
  }, null, 2))
  console.log('RAG browser checks passed.')
} finally { await browser.close() }
