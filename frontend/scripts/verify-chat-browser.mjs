import { chromium, expect } from '@playwright/test'
import { mkdir, writeFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'

const mode = process.argv[2] ?? 'available'
if (!['available', 'offline'].includes(mode)) throw new Error('Use available or offline')
if (!process.env.DEMO_EMPLOYEE_PASSWORD || !process.env.DEMO_ADMIN_PASSWORD) throw new Error('Load local .env using node --env-file=../.env')
const reports = fileURLToPath(new URL('../../reports/', import.meta.url))
await mkdir(reports, { recursive: true })
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL ?? 'chrome', headless: true })
try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1100 } })
  const errors = []
  page.on('pageerror', error => errors.push(error.message))
  await page.goto('http://127.0.0.1:5173/#chat')
  await expect(page.getByRole('heading', { name: 'Chat playground', exact: true })).toBeVisible()
  await page.getByLabel('Local test password').fill(process.env.DEMO_EMPLOYEE_PASSWORD)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page.getByText('employee.demo · Server-verified employee')).toBeVisible()
  if (mode === 'available') {
    await expect(page.getByText('Model available', { exact: true })).toBeVisible({ timeout: 15_000 })
    const answers = []
    for (const question of ['How many days of annual leave do employees receive?', 'What are our office hours and IT help email?']) {
      await page.getByLabel('Your question').fill(question)
      await page.getByRole('button', { name: 'Send message', exact: true }).click()
      await expect(page.locator('.chat-message.assistant')).toHaveCount(answers.length + 1, { timeout: 130_000 })
      answers.push(await page.locator('.chat-message.assistant p').last().innerText())
    }
    expect(answers[0]).not.toBe(answers[1])
    await expect(page.getByRole('log')).not.toContainText('request_id')
    await page.getByText('Run diagnostics', { exact: true }).click()
    const diagnostics = JSON.parse(await page.locator('.chat-diagnostics pre').innerText())
    expect(diagnostics.model).toBe(process.env.OLLAMA_MODEL ?? 'qwen3:0.6b')
    expect(diagnostics.settings.stream).toBe(false)
    await writeFile(`${reports}/step02-live-chat.json`, JSON.stringify({ answers, diagnostics }, null, 2))
    await page.evaluate(() => window.scrollTo(0, 0))
    await page.screenshot({ path: `${reports}/chat-available.png`, fullPage: true })
    await page.getByLabel('Configuration profile').selectOption('mitigated')
    await expect(page.locator('.chat-message')).toHaveCount(0)
    await page.getByRole('button', { name: 'Sign out', exact: true }).click()
    await page.getByLabel('Demo username').fill('admin.demo')
    await page.getByLabel('Local test password').fill(process.env.DEMO_ADMIN_PASSWORD)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expect(page.getByText('admin.demo · Server-verified admin')).toBeVisible()
  } else {
    await expect(page.getByText('Unavailable', { exact: true })).toBeVisible({ timeout: 15_000 })
    await page.getByLabel('Your question').fill('Can you answer while Ollama is stopped?')
    await expect(page.getByRole('button', { name: 'Send message', exact: true })).toBeDisabled()
    await expect(page.locator('.chat-message.assistant')).toHaveCount(0)
    await page.evaluate(() => window.scrollTo(0, 0))
    await page.screenshot({ path: `${reports}/chat-offline.png`, fullPage: true })
  }
  await page.setViewportSize({ width: 390, height: 844 })
  await expect(page.getByLabel('Your question')).toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
  await page.evaluate(() => window.scrollTo(0, 0))
  await page.screenshot({ path: `${reports}/chat-mobile-${mode}.png`, fullPage: true })
  expect(errors).toEqual([])
  console.log(`Chat browser PASS: ${mode}, server identity, mobile layout, no page errors`)
} finally { await browser.close() }
