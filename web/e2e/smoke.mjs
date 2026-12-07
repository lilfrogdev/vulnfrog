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
      const reason = req.failure()?.errorText || 'unknown'
      if (reason === 'net::ERR_ABORTED') return
      errors.push(`requestfailed: ${req.method()} ${req.url()} (${reason})`)
    })
    page.on('response', (res) => {
      if (res.status() >= 400) {
        errors.push(`http ${res.status()}: ${res.request().method()} ${res.url()}`)
      }
    })

    // 1. Login + Overview, wait for both overview and trend chart requests
    await page.goto(baseURL, { waitUntil: 'networkidle' })
    await page.locator('input[type="email"]').fill('admin@vulnfrog.local')
    await page.locator('input[type="password"]').fill('vulnfrog-demo')
    await Promise.all([
      page.waitForResponse((r) => r.url().endsWith('/api/v1/overview') && r.status() === 200),
      page.waitForResponse((r) => r.url().includes('/api/v1/trends') && r.status() === 200),
      page.locator('button[type="submit"]').click(),
    ])
    await page.getByText('prod-api-1').first().waitFor({ timeout: 10000 })
    await page.getByText('prod-db-edge-2').first().waitFor({ timeout: 10000 })
    await page.getByRole('heading', { name: /Findings & Posture Trend/i }).waitFor({ timeout: 10000 })
    for (const range of ['7d', '90d']) {
      await Promise.all([
        page.waitForResponse(
          (r) => r.url().includes('/api/v1/trends') && r.url().includes(`range=${range}`) && r.status() === 200,
        ),
        page.getByRole('button', { name: range, exact: true }).click(),
      ])
    }

    // 2. Inventory tabs + search filtering
    await page.getByRole('link', { name: 'Inventory', exact: true }).click()
    await page.waitForURL('**/inventory')
    await page.getByRole('heading', { name: 'Fleet Inventory' }).waitFor({ timeout: 10000 })
    const packagesPanel = page.getByRole('tabpanel', { name: /Packages/i })
    const containersPanel = page.getByRole('tabpanel', { name: /Containers/i })
    const servicesPanel = page.getByRole('tabpanel', { name: /Services/i })
    await packagesPanel.getByText(/openssh-server|openssl/).first().waitFor({ timeout: 10000 })

    await page.getByRole('tab', { name: /Containers/i }).click()
    await containersPanel.getByText('api-gateway').first().waitFor({ timeout: 10000 })

    await page.getByRole('tab', { name: /Services/i }).click()
    await servicesPanel.getByText('sshd').first().waitFor({ timeout: 10000 })

    await page.getByRole('tab', { name: /Packages/i }).click()
    const inventorySearch = page.getByLabel('Search inventory')
    await Promise.all([
      page.waitForResponse(
        (r) =>
          r.url().includes('/api/v1/inventory') &&
          r.url().includes('type=packages') &&
          r.url().includes('q=openssh') &&
          r.status() === 200,
      ),
      inventorySearch.fill('openssh'),
    ])
    await packagesPanel.getByText('openssh-server').first().waitFor({ timeout: 10000 })
    await packagesPanel.getByText('nginx', { exact: true }).first().waitFor({ state: 'hidden', timeout: 10000 })
    assert.equal(
      await packagesPanel.getByText('nginx', { exact: true }).count(),
      0,
      'inventory search should filter out non-matching packages',
    )
    await inventorySearch.fill('')
    await packagesPanel.getByText('nginx', { exact: true }).first().waitFor({ timeout: 10000 })

    // 3. Attack Surface
    await page.getByRole('link', { name: 'Attack Surface' }).click()
    await page.waitForURL('**/attack-surface')
    await page.getByRole('heading', { name: 'Attack Surface' }).first().waitFor({ timeout: 10000 })
    await page.locator('tbody').getByText('prod-api-1').first().waitFor({ timeout: 10000 })

    // 4. CVE Triage: CVE example then zero-day package mode
    await page.getByRole('link', { name: 'CVE Triage', exact: true }).click()
    await page.waitForURL('**/triage')
    await page.getByRole('heading', { name: /CVE & Zero-Day Triage/i }).waitFor({ timeout: 10000 })
    await Promise.all([
      page.waitForResponse(
        (r) => r.url().endsWith('/api/v1/triage') && r.request().method() === 'POST' && r.status() === 200,
      ),
      page.getByRole('button', { name: 'CVE-2024-6387', exact: true }).click(),
    ])
    await page.getByText(/OpenSSH regreSSHion/i).first().waitFor({ timeout: 10000 })
    await page.getByText('Exploitable Now').first().waitFor({ timeout: 10000 })
    await page.getByText('prod-api-1').first().waitFor({ timeout: 10000 })

    await Promise.all([
      page.waitForResponse(
        (r) => r.url().endsWith('/api/v1/triage') && r.request().method() === 'POST' && r.status() === 200,
      ),
      page.getByRole('button', { name: 'openssl', exact: true }).click(),
    ])
    await page.getByText(/OpenSSH regreSSHion/i).waitFor({ state: 'hidden', timeout: 10000 })
    await page.getByRole('heading', { name: 'Per-host verdicts' }).waitFor({ timeout: 10000 })
    assert.equal(await page.locator('#triage-package').inputValue(), 'openssl')
    await page.locator('article').first().waitFor({ timeout: 10000 })

    // 5. Findings + Drawer
    await page.getByRole('link', { name: 'Findings' }).click()
    await page.waitForURL('**/findings')
    await page.getByRole('heading', { name: 'Findings' }).first().waitFor({ timeout: 10000 })
    const firstRow = page.locator('tbody tr').first()
    await firstRow.waitFor({ timeout: 10000 })
    await firstRow.click()
    await page.getByText('Remediation').first().waitFor({ timeout: 5000 })
    await page.keyboard.press('Escape')
    await page.getByText('Remediation').first().waitFor({ state: 'hidden', timeout: 5000 })

    // 6. Hosts + Enroll modal (create invite, tab switching, collapsible)
    await page.getByRole('link', { name: 'Hosts' }).click()
    await page.waitForURL('**/hosts')
    await page.getByText('prod-api-1').first().waitFor({ timeout: 10000 })
    await page.getByRole('button', { name: 'Enroll Host' }).first().click()
    await page.getByRole('heading', { name: /Enroll a host/i }).waitFor({ timeout: 5000 })
    await page.locator('#enroll-host-label').fill('smoke-server')
    await Promise.all([
      page.waitForResponse(
        (r) =>
          r.url().includes('/api/v1/enrollment-tokens') && r.request().method() === 'POST' && r.ok(),
      ),
      page.getByRole('button', { name: /Create invite/i }).click(),
    ])
    await page.getByText('One-time invite ready').waitFor({ timeout: 5000 })
    await page.getByRole('tab', { name: /Run on server/i }).waitFor({ timeout: 5000 })
    await page.getByText(/curl -fsSL/).first().waitFor({ timeout: 5000 })
    await page.getByRole('tab', { name: /Ask your agent/i }).click()
    await page.getByText(/Install and enroll vulnfrog-agent/i).first().waitFor({ timeout: 5000 })
    await page.getByRole('tab', { name: /Run on server/i }).click()
    await page.getByRole('button', { name: /What does this script do\?/i }).click()
    await page.getByText(/Detects your CPU architecture/i).waitFor({ timeout: 5000 })
    await page.keyboard.press('Escape')
    await page.getByRole('heading', { name: /Enroll a host/i }).waitFor({ state: 'hidden', timeout: 5000 })

    // 7. Host Detail across all six tabs
    await page.goto(`${baseURL}/hosts/hst_demo_prod_api_1`, { waitUntil: 'networkidle' })
    await page.getByText('prod-api-1').first().waitFor({ timeout: 10000 })
    for (const tab of ['Overview', 'Ports & Firewall', 'Docker', 'Packages & CVEs', 'TLS Certificates', 'Drift']) {
      await page.getByRole('button', { name: new RegExp(tab, 'i') }).first().click()
    }

    // 8. Alerts & Policy tabs
    await page.getByRole('link', { name: 'Alerts & Policy' }).click()
    await page.waitForURL('**/alerts')
    await page.getByRole('heading', { name: 'Alerts & Policy' }).first().waitFor({ timeout: 10000 })
    await page.getByRole('button', { name: /Security Policy/i }).click()
    await page.getByText('Alert routing').first().waitFor({ timeout: 5000 })
    await page.getByRole('button', { name: /Delivery Log/i }).click()

    // 9. MCP & API Keys
    await page.getByRole('link', { name: 'MCP & API Keys' }).click()
    await page.waitForURL('**/mcp')
    await page.getByText('demo-mcp-key').first().waitFor({ timeout: 10000 })

    // 10. Compliance & ConMon
    await page.getByRole('link', { name: 'Compliance', exact: true }).click()
    await page.waitForURL('**/compliance')
    await page.getByRole('heading', { name: 'Compliance & ConMon' }).waitFor({ timeout: 10000 })

    const complianceMatrix = page.locator('section', {
      has: page.getByRole('heading', { name: 'Host Compliance Matrix' }),
    })
    await complianceMatrix.getByText('prod-api-1').first().waitFor({ timeout: 10000 })
    await complianceMatrix.getByText('db-01').first().waitFor({ timeout: 10000 })

    const scFamily = page.getByRole('button', { name: 'Filter by SC controls' })
    await scFamily.click()
    assert.equal(await scFamily.getAttribute('aria-pressed'), 'true', 'SC family filter should activate')
    await scFamily.click()
    assert.equal(await scFamily.getAttribute('aria-pressed'), 'false', 'SC family filter should clear')

    await page.getByRole('button', { name: 'KEV', exact: true }).click()
    await page.getByRole('button', { name: 'Overdue', exact: true }).click()
    await page.getByRole('button', { name: 'All', exact: true }).click()

    const slaSection = page.locator('section', {
      has: page.getByRole('heading', { name: /ConMon Remediation SLA/i }),
    })
    await slaSection.locator('tbody tr').first().click()
    await page.getByText('Compliance & SLA').first().waitFor({ timeout: 5000 })
    await page.keyboard.press('Escape')
    await page.getByText('Compliance & SLA').first().waitFor({ state: 'hidden', timeout: 5000 })

    const poamResponse = await page.request.get(`${baseURL}/api/v1/compliance/poam.csv`)
    assert.equal(poamResponse.status(), 200, 'GET /api/v1/compliance/poam.csv should return 200')
    assert.match(
      poamResponse.headers()['content-type'] || '',
      /text\/csv/i,
      'POA&M export should be served as text/csv',
    )
    assert.ok((await poamResponse.text()).includes('POA&M ID'), 'POA&M CSV should include a POA&M ID header')

    const oscalResponse = await page.request.get(`${baseURL}/api/v1/compliance/oscal.json`)
    assert.equal(oscalResponse.status(), 200, 'GET /api/v1/compliance/oscal.json should return 200')
    assert.match(
      oscalResponse.headers()['content-type'] || '',
      /application\/json/i,
      'OSCAL export should be served as application/json',
    )
    const oscal = await oscalResponse.json()
    assert.equal(
      oscal?.['assessment-results']?.metadata?.['oscal-version'],
      '1.1.2',
      'OSCAL assessment results should declare OSCAL 1.1.2',
    )

    const healthResponse = await page.request.get(`${baseURL}/api/v1/health`)
    assert.equal(healthResponse.status(), 200, 'GET /api/v1/health should return 200')
    const health = await healthResponse.json()
    assert.equal(typeof health.fips_build, 'boolean', 'health.fips_build should be a boolean')
    assert.equal(typeof health.airgap_mode, 'boolean', 'health.airgap_mode should be a boolean')
    assert.equal(health.log_driver, 'parquet', 'health.log_driver should report the parquet log store')

    const installScript = await fetch(`${baseURL}/install.sh`)
    assert.equal(installScript.status, 200, 'GET /install.sh should return 200')
    assert.match(
      installScript.headers.get('content-type') || '',
      /text\/x-shellscript/i,
      'GET /install.sh should be served as a shell script',
    )
    assert.ok((await installScript.text()).includes('vulnfrog-agent'), 'install.sh should reference vulnfrog-agent')

    // 11. Security Logs & FIM
    await page.getByRole('link', { name: 'Logs & FIM', exact: true }).click()
    await page.waitForURL('**/logs')
    await page.getByRole('heading', { name: /Security Logs & File Integrity/i }).waitFor({ timeout: 10000 })
    await page.getByText('Parquet Archive').first().waitFor({ timeout: 10000 })

    const logsSection = page.locator('section', { has: page.getByRole('heading', { name: 'Event Stream' }) })
    await logsSection.locator('tbody tr').first().waitFor({ timeout: 10000 })
    await logsSection.getByText('prod-api-1').first().waitFor({ timeout: 10000 })
    await logsSection.getByText('185.220.101.47').first().waitFor({ timeout: 10000 })

    await page.getByLabel('Filter by source').click()
    await Promise.all([
      page.waitForResponse(
        (r) => r.url().includes('/api/v1/logs') && r.url().includes('source=firewall') && r.status() === 200,
      ),
      page.getByRole('option', { name: 'Firewall' }).click(),
    ])
    await page.getByLabel('Filter by source').click()
    await Promise.all([
      page.waitForResponse(
        (r) => r.url().includes('/api/v1/logs') && !r.url().includes('source=') && r.status() === 200,
      ),
      page.getByRole('option', { name: 'All sources' }).click(),
    ])

    const logSearch = page.getByLabel('Search security logs')
    await Promise.all([
      page.waitForResponse(
        (r) =>
          r.url().includes('/api/v1/logs') && r.url().includes('q=185.220.101.47') && r.status() === 200,
      ),
      logSearch.fill('185.220.101.47'),
    ])
    await Promise.all([
      page.waitForResponse(
        (r) => r.url().includes('/api/v1/logs') && !r.url().includes('q=') && r.status() === 200,
      ),
      logSearch.fill(''),
    ])

    await logsSection.locator('tbody tr').first().locator('td:nth-child(2)').click()
    await logsSection.getByText('Event ID', { exact: true }).first().waitFor({ timeout: 5000 })

    await page.getByRole('tab', { name: /File Integrity/i }).click()
    const fimSection = page.locator('section', { has: page.getByRole('heading', { name: 'Monitored Files' }) })
    const fimRows = fimSection.locator('tbody')
    await fimSection.getByText('/etc/ssh/sshd_config', { exact: true }).first().waitFor({ timeout: 10000 })
    await fimSection.getByText('/etc/ld.so.preload', { exact: true }).first().waitFor({ timeout: 10000 })
    await fimRows.getByText('Verified', { exact: true }).first().waitFor({ timeout: 10000 })
    await fimRows.getByText('Hash modified', { exact: true }).first().waitFor({ timeout: 10000 })
    assert.ok(
      (await fimRows.getByText(/^(Modified|Alert)$/).count()) > 0,
      'FIM should surface at least one Modified or Alert baseline',
    )

    const logsResponse = await page.request.get(`${baseURL}/api/v1/logs`)
    assert.equal(logsResponse.status(), 200, 'GET /api/v1/logs should return 200')
    const logsData = await logsResponse.json()
    assert.ok(logsData.events.length > 0, 'GET /api/v1/logs should return seeded events')
    assert.equal(logsData.stats?.driver, 'parquet', 'GET /api/v1/logs stats.driver should be parquet')

    const fimResponse = await page.request.get(`${baseURL}/api/v1/fim`)
    assert.equal(fimResponse.status(), 200, 'GET /api/v1/fim should return 200')
    const fimData = await fimResponse.json()
    assert.ok(fimData.entries.length > 0, 'GET /api/v1/fim should return monitored files')
    assert.ok(fimData.summary?.monitored_files > 0, 'GET /api/v1/fim summary.monitored_files should be non-zero')
    assert.ok(fimData.recent_changes.length > 0, 'GET /api/v1/fim should return recent changes')

    // 12. Runtime Detection (eBPF)
    await page.getByRole('link', { name: 'Runtime', exact: true }).click()
    await page.waitForURL('**/runtime')
    await page.getByRole('heading', { name: /Runtime Detection/i }).waitFor({ timeout: 10000 })
    await page.getByRole('heading', { name: 'Fleet Sensor Status' }).waitFor({ timeout: 10000 })
    await page.getByRole('heading', { name: /Runtime Detections & Telemetry/i }).waitFor({ timeout: 10000 })

    await page.getByText('3/4 CO-RE eBPF Active').first().waitFor({ timeout: 10000 })

    const sensorSection = page.locator('section', {
      has: page.getByRole('heading', { name: 'Fleet Sensor Status' }),
    })
    for (const host of ['prod-api-1', 'prod-db-edge-2', 'worker-edge-3', 'db-01']) {
      await sensorSection.getByText(host, { exact: true }).first().waitFor({ timeout: 10000 })
    }
    await sensorSection.getByText('CO-RE eBPF').first().waitFor({ timeout: 10000 })
    await sensorSection.getByText('BTF', { exact: true }).first().waitFor({ timeout: 10000 })

    const runtimeSection = page.locator('section', {
      has: page.getByRole('heading', { name: /Runtime Detections & Telemetry/i }),
    })
    await runtimeSection.getByText('T1059.004').first().waitFor({ timeout: 10000 })
    await runtimeSection.getByText('prod-api-1').first().waitFor({ timeout: 10000 })

    await page.getByLabel('Filter by kind').click()
    await Promise.all([
      page.waitForResponse(
        (r) => r.url().includes('/api/v1/runtime/events') && r.url().includes('kind=exec') && r.status() === 200,
      ),
      page.getByRole('option', { name: 'Exec' }).click(),
    ])
    await page.getByLabel('Filter by kind').click()
    await Promise.all([
      page.waitForResponse(
        (r) => r.url().includes('/api/v1/runtime/events') && !r.url().includes('kind=') && r.status() === 200,
      ),
      page.getByRole('option', { name: 'All kinds' }).click(),
    ])

    const runtimeSearch = page.getByLabel('Search runtime events')
    await Promise.all([
      page.waitForResponse(
        (r) =>
          r.url().includes('/api/v1/runtime/events') && r.url().includes('q=T1059.004') && r.status() === 200,
      ),
      runtimeSearch.fill('T1059.004'),
    ])
    await Promise.all([
      page.waitForResponse(
        (r) => r.url().includes('/api/v1/runtime/events') && !r.url().includes('q=') && r.status() === 200,
      ),
      runtimeSearch.fill(''),
    ])

    await runtimeSection.locator('tbody tr').first().locator('td:nth-child(2)').click()
    await runtimeSection.getByText('Event ID', { exact: true }).first().waitFor({ timeout: 5000 })

    const runtimeSummaryResponse = await page.request.get(`${baseURL}/api/v1/runtime/summary`)
    assert.equal(runtimeSummaryResponse.status(), 200, 'GET /api/v1/runtime/summary should return 200')
    const runtimeSummary = await runtimeSummaryResponse.json()
    assert.equal(runtimeSummary.active_sensors, 3, 'runtime summary active_sensors should be 3')
    assert.equal(runtimeSummary.total_hosts, 4, 'runtime summary total_hosts should be 4')
    assert.equal(runtimeSummary.hosts.length, 4, 'runtime summary should list all four hosts')
    assert.ok(runtimeSummary.recent_detections.length > 0, 'runtime summary should include recent detections')

    const runtimeEventsResponse = await page.request.get(`${baseURL}/api/v1/runtime/events`)
    assert.equal(runtimeEventsResponse.status(), 200, 'GET /api/v1/runtime/events should return 200')
    const runtimeEvents = await runtimeEventsResponse.json()
    assert.ok(runtimeEvents.events.length > 0, 'GET /api/v1/runtime/events should return seeded events')
    assert.equal(runtimeEvents.stats?.driver, 'parquet', 'runtime events stats.driver should be parquet')

    assert.deepEqual(errors, [], `UI smoke test encountered runtime/network errors:\n${errors.join('\n')}`)
    console.log(
      'UI smoke test passed: all 12 routes + interactive flows (trends, inventory tabs/search, triage, enroll, compliance exports, security logs, FIM, eBPF runtime, drawers) with 0 errors.',
    )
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
