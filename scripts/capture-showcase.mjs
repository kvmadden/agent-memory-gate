// Captures the write gate showcase at device scale 2, each a viewport shot that
// must fit with no scrolling. It starts the console on a free loopback port, so
// the page shows a real session through the real gate. Playwright is the pinned
// dev dependency in package.json, resolved from this repo's node_modules only:
// run `npm ci`, `npx playwright install chromium`, then `npm run capture:showcase`.
// Pass `-- --out <dir>` to write somewhere other than docs/media/,
// `--theme light` to use the console's Theme button, and
// `-- --size <width>x<height>` (repeatable) to replace the default sizes.
import { readFileSync } from 'node:fs'
import { mkdir } from 'node:fs/promises'
import path from 'node:path'
import { chromium } from 'playwright'
import { createConsoleServer } from '../web/console/server.js'
import { imageFailures, layoutFailures, parseArgs, shotName } from './showcase-checks.mjs'

let options
try {
  options = parseArgs(process.argv.slice(2))
} catch (err) {
  console.error(err.message)
  process.exit(2)
}
await mkdir(options.out, { recursive: true })

const server = createConsoleServer()
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
const origin = `http://127.0.0.1:${server.address().port}`
const failures = []
let browser
try {
  browser = await chromium.launch()
  for (const size of options.sizes) {
    const { width, height } = size
    const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 2, reducedMotion: 'reduce', colorScheme: options.theme })
    await page.goto(`${origin}/showcase`)
    await page.evaluate(() => fetch('/api/showcase/reset', { method: 'POST' }))
    // The console defaults to dark even on a light OS. Exercise its saved choice.
    if (options.theme === 'light') {
      await page.locator('#theme').click()
      await page.mouse.move(0, 0)
    }
    await page.reload()
    await page.waitForSelector('body[data-ready=true]')
    await page.evaluate(() => document.fonts.ready)
    const metrics = await page.evaluate(() => {
      const doc = document.documentElement
      // A shrinking flex item can paint over its neighbor without widening the page.
      const headerOverflow = [...document.querySelectorAll('.sc-topbar, .sc-topbar *:not(.sr-only)')]
        .filter(el => el.scrollWidth > el.clientWidth + 1)
        .map(el => el.id || el.className || el.tagName)
      const clipped = [...document.querySelectorAll('.sc-main *')].filter(el => {
        const style = getComputedStyle(el)
        return /hidden|clip/.test(style.overflow) && el.scrollHeight > el.clientHeight + 1 && !el.matches('.sc-bar, .sc-who')
      }).map(el => el.className || el.tagName)
      const small = [...document.querySelectorAll('button, a')].filter(el => {
        const box = el.getBoundingClientRect()
        return box.width && (box.height < 44 || box.width < 44)
      }).map(el => el.textContent.trim())
      return { scrollWidth: doc.scrollWidth, innerWidth, scrollHeight: doc.scrollHeight, innerHeight, clipped, small,
        headerOverflow, theme: doc.dataset.theme, scheme: getComputedStyle(doc).colorScheme }
    })
    const name = shotName({ ...size, theme: options.theme })
    const file = path.join(options.out, name)
    await page.screenshot({ path: file, fullPage: false })
    const bytes = readFileSync(file)
    console.log(name, bytes.length, 'bytes', JSON.stringify(metrics))
    failures.push(...layoutFailures(name, metrics, options.theme), ...imageFailures(name, bytes, size))
    await page.close()
  }
} finally {
  await browser?.close()
  await new Promise(resolve => server.close(resolve))
}
if (failures.length) {
  console.error(failures.join('\n'))
  process.exit(1)
}
console.log(`ok: ${options.sizes.length} images in ${options.out}`)
