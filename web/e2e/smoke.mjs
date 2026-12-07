import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import fs from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright-core'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(__dirname, '../..')
const hubBin = process.env.VULNFROG_HUB_BIN || path.join(repoRoot, 'bin', 'vulnfrog-hub')

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer()
    srv.unref()
    srv.on('error', reject)
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address()
      const port = typeof addr === 'object' && addr ? addr.port : 0
      srv.close(() => resolve(port))
    })
  })
}

function findChromiumExecutable() {
  if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH) {
    return process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH
  }
  const defaultPath = chromium.executablePath()
  if (defaultPath && fs.existsSync(defaultPath)) {
    return defaultPath
  }
  const cacheDirs = [
    path.join(os.homedir(), 'Library', 'Caches', 'ms-playwright'),
    path.join(os.homedir(), '.cache', 'ms-playwright'),
  ]
  const suffixes = [
    path.join('chrome-headless-shell-mac-arm64', 'chrome-headless-shell'),
    path.join('chrome-headless-shell-mac-x64', 'chrome-headless-shell'),
    path.join('chrome-headless-shell-linux64', 'chrome-headless-shell'),
    path.join('chrome-mac-arm64', 'Google Chrome for Testing.app', 'Contents', 'MacOS', 'Google Chrome for Testing'),
    path.join('chrome-linux', 'chrome'),
  ]
  for (const dir of cacheDirs) {
    if (!fs.existsSync(dir)) continue
    const entries = fs.readdirSync(dir).filter((e) => e.startsWith('chromium')).sort().reverse()
    for (const entry of entries) {
      for (const suffix of suffixes) {
        const candidate = path.join(dir, entry, suffix)
        if (fs.existsSync(candidate)) return candidate
      }
    }
  }
  const systemPaths = [
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/usr/bin/google-chrome',
  ]
  return systemPaths.find((p) => fs.existsSync(p))
}

async function waitForHealth(baseURL, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseURL}/api/v1/health`)
      if (res.ok) return
    } catch {
      // Retry until hub binds or timeout expires.
    }
    await new Promise((r) => setTimeout(r, 150))
  }
  throw new Error(`vulnfrog-hub did not become healthy at ${baseURL} within ${timeoutMs}ms`)
}

async function run() {
  assert.ok(fs.existsSync(hubBin), `Hub binary not found at ${hubBin}. Run "make build" first.`)

  const port = await getFreePort()
  const baseURL = `http://127.0.0.1:${port}`
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulnfrog-ui-smoke-'))
  const dbPath = path.join(tmpDir, 'demo.db')

  const hubLogs = []
  const hub = spawn(hubBin, ['--demo', '--listen', `127.0.0.1:${port}`, '--base-url', baseURL, '--db', dbPath], {
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  hub.stdout.on('data', (d) => hubLogs.push(d.toString()))
  hub.stderr.on('data', (d) => hubLogs.push(d.toString()))

  let browser
  try {
    await waitForHealth(baseURL)

    const executablePath = findChromiumExecutable()
    browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) })
    const context = await browser.newContext({ viewport: { width: 1440, height: 960 } })
    const page = await context.newPage()

    const errors = []
    page.on('pageerror', (err) => errors.push(`pageerror: ${err.message}`))
    page.on('console', (msg) => {
      if (msg.type() === 'error') errors.push(`console.error: ${msg.text()}`)
    })
    page.on('requestfailed', (req) => {
      errors.push(`requestfailed: ${req.method()} ${req.url()} (${req.failure()?.errorText || 'unknown'})`)
    })
    page.on('response', (res) => {
      if (res.status() >= 400) {
        errors.push(`http ${res.status()}: ${res.request().method()} ${res.url()}`)
      }
    })

    // 1. Login via UI form
    await page.goto(baseURL, { waitUntil: 'networkidle' })
    await page.locator('input[type="email"]').fill('admin@vulnfrog.local')
    await page.locator('input[type="password"]').fill('vulnfrog-demo')
    await Promise.all([
      page.waitForResponse((r) => r.url().endsWith('/api/v1/overview') && r.status() === 200),
      page.locator('button[type="submit"]').click(),
    ])
    await page.getByText('prod-api-1').first().waitFor({ timeout: 10000 })
    await page.getByText('prod-db-edge-2').first().waitFor({ timeout: 10000 })

    // 2. Attack Surface
    await page.getByRole('link', { name: 'Attack Surface' }).click()
    await page.waitForURL('**/attack-surface')
    await page.getByRole('heading', { name: 'Attack Surface' }).first().waitFor({ timeout: 10000 })
    await page.locator('tbody').getByText('prod-api-1').first().waitFor({ timeout: 10000 })

    // 3. Findings + Drawer
    await page.getByRole('link', { name: 'Findings' }).click()
    await page.waitForURL('**/findings')
    await page.getByRole('heading', { name: 'Findings' }).first().waitFor({ timeout: 10000 })
    const firstRow = page.locator('tbody tr').first()
    await firstRow.waitFor({ timeout: 10000 })
    await firstRow.click()
    await page.getByText('Remediation').first().waitFor({ timeout: 5000 })
    await page.keyboard.press('Escape')

    // 4. Hosts + Enroll modal + Host Detail tabs
    await page.getByRole('link', { name: 'Hosts' }).click()
    await page.waitForURL('**/hosts')
    await page.getByText('prod-api-1').first().waitFor({ timeout: 10000 })
    await page.getByRole('button', { name: 'Enroll Host' }).first().click()
    await page.getByRole('heading', { name: /Enroll/i }).first().waitFor({ timeout: 5000 })
    await page.keyboard.press('Escape')

    await page.goto(`${baseURL}/hosts/hst_demo_prod_api_1`, { waitUntil: 'networkidle' })
    await page.getByText('prod-api-1').first().waitFor({ timeout: 10000 })
    for (const tab of ['Ports & Firewall', 'Docker', 'Packages & CVEs', 'TLS Certificates', 'Drift']) {
      await page.getByRole('button', { name: new RegExp(tab, 'i') }).first().click()
    }

    // 5. Alerts & Policy tabs
    await page.getByRole('link', { name: 'Alerts & Policy' }).click()
    await page.waitForURL('**/alerts')
    await page.getByRole('heading', { name: 'Alerts & Policy' }).first().waitFor({ timeout: 10000 })
    await page.getByRole('button', { name: /Security Policy/i }).click()
    await page.getByText('Alert routing').first().waitFor({ timeout: 5000 })
    await page.getByRole('button', { name: /Delivery Log/i }).click()

    // 6. MCP & API Keys
    await page.getByRole('link', { name: 'MCP & API Keys' }).click()
    await page.waitForURL('**/mcp')
    await page.getByText('demo-mcp-key').first().waitFor({ timeout: 10000 })

    assert.deepEqual(errors, [], `UI smoke test encountered runtime/network errors:\n${errors.join('\n')}`)
    console.log('UI smoke test passed: all 7 routes + interactive drawers/modals/tabs rendered with 0 errors.')
  } catch (err) {
    if (hubLogs.length > 0) {
      console.error('--- vulnfrog-hub logs ---\n' + hubLogs.join(''))
    }
    throw err
  } finally {
    if (browser) await browser.close()
    hub.kill('SIGTERM')
    await new Promise((r) => setTimeout(r, 250))
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
}

run().catch((err) => {
  console.error(err)
  process.exit(1)
})
