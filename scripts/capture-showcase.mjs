// Captures the write gate showcase at three viewports, at device scale 2, into
// docs/media/, each a viewport shot that must fit with no scrolling. It starts the console on a free loopback port, so the page shows
// a real session through the real gate. Needs Playwright with Chromium already
// installed: PLAYWRIGHT_MODULE may point to an installed copy.
import { createConsoleServer } from '../web/console/server.js'

const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright')
const SHOTS = [
  { width: 1600, height: 1000, fullPage: false },
  { width: 1440, height: 900, fullPage: false },
  { width: 390, height: 844, fullPage: false },
]

const server = createConsoleServer()
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
const origin = `http://127.0.0.1:${server.address().port}`
const browser = await chromium.launch()
const failures = []
try {
  for (const { width, height, fullPage } of SHOTS) {
    const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 2, reducedMotion: 'reduce', colorScheme: 'dark' })
    await page.goto(`${origin}/showcase`)
    await page.evaluate(() => fetch('/api/showcase/reset', { method: 'POST' }))
    await page.reload()
    await page.waitForSelector('body[data-ready=true]')
    await page.evaluate(() => document.fonts.ready)
    const metrics = await page.evaluate(() => {
      const doc = document.documentElement
      const clipped = [...document.querySelectorAll('.sc-main *')].filter(el => {
        const style = getComputedStyle(el)
        return /hidden|clip/.test(style.overflow) && el.scrollHeight > el.clientHeight + 1 && !el.matches('.sc-bar, .sc-who')
      }).map(el => el.className || el.tagName)
      const small = [...document.querySelectorAll('button, a')].filter(el => {
        const box = el.getBoundingClientRect()
        return box.width && (box.height < 44 || box.width < 44)
      }).map(el => el.textContent.trim())
      return { scrollWidth: doc.scrollWidth, innerWidth, scrollHeight: doc.scrollHeight, innerHeight, clipped, small }
    })
    const name = `showcase-${width}x${height}@2x.png`
    await page.screenshot({ path: new URL(`../docs/media/${name}`, import.meta.url).pathname, fullPage })
    console.log(name, JSON.stringify(metrics))
    if (metrics.scrollWidth > metrics.innerWidth) failures.push(`${name}: scrollWidth ${metrics.scrollWidth} > innerWidth ${metrics.innerWidth}`)
    if (metrics.scrollHeight > metrics.innerHeight) failures.push(`${name}: page scrolls vertically (${metrics.scrollHeight} > ${metrics.innerHeight})`)
    if (metrics.clipped.length) failures.push(`${name}: clipped content in ${metrics.clipped.join(', ')}`)
    if (metrics.small.length) failures.push(`${name}: targets under 44px: ${metrics.small.join(', ')}`)
    await page.close()
  }
} finally {
  await browser.close()
  await new Promise(resolve => server.close(resolve))
}
if (failures.length) {
  console.error(failures.join('\n'))
  process.exit(1)
}
