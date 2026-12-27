// Pure checks for scripts/capture-showcase.mjs. They need no browser, so
// test/capture-showcase.test.js runs them in CI.
import path from 'node:path'
import { fileURLToPath } from 'node:url'

export const DEFAULT_OUT = fileURLToPath(new URL('../docs/media/', import.meta.url))
export const DEFAULT_SIZES = [
  { width: 1600, height: 1000 },
  { width: 1440, height: 900 },
  { width: 390, height: 844 },
]

const USAGE = 'usage: capture-showcase.mjs [--out <dir>] [--theme dark|light] [--size <width>x<height>]...  (each side 200 to 4000)'

// --out writes the images somewhere other than docs/media/, for a proof run that
// must not touch the committed images. Each --size replaces the default sizes.
export function parseArgs(argv) {
  let out = DEFAULT_OUT
  let theme = 'dark'
  const sizes = []
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    const value = argv[i + 1]
    if (arg === '--out' && value && !value.startsWith('--')) {
      out = path.resolve(value)
      i++
    } else if (arg === '--theme' && (value === 'dark' || value === 'light')) {
      theme = value
      i++
    } else if (arg === '--size' && /^\d{3,4}x\d{3,4}$/.test(value ?? '')) {
      const [width, height] = value.split('x').map(Number)
      if (width < 200 || height < 200 || width > 4000 || height > 4000) throw new Error(USAGE)
      if (!sizes.some(s => s.width === width && s.height === height)) sizes.push({ width, height })
      i++
    } else {
      throw new Error(USAGE)
    }
  }
  return { out, sizes: sizes.length ? sizes : DEFAULT_SIZES, theme }
}

export function shotName({ width, height, theme }) {
  return `showcase-${theme === 'light' ? 'light-' : ''}${width}x${height}@2x.png`
}

// Every capture is a viewport shot that must fit with no scrolling.
export function layoutFailures(name, m, theme = 'dark') {
  const failures = []
  if (m.theme !== theme || m.scheme !== theme) failures.push(`${name}: expected ${theme} theme, got ${m.theme} with color-scheme ${m.scheme}`)
  if (m.headerOverflow.length) failures.push(`${name}: header content overflows in ${m.headerOverflow.join(', ')}`)
  if (m.scrollWidth > m.innerWidth) failures.push(`${name}: page scrolls sideways (${m.scrollWidth} > ${m.innerWidth})`)
  if (m.scrollHeight > m.innerHeight) failures.push(`${name}: page scrolls vertically (${m.scrollHeight} > ${m.innerHeight})`)
  if (m.clipped.length) failures.push(`${name}: clipped content in ${m.clipped.join(', ')}`)
  if (m.small.length) failures.push(`${name}: targets under 44px: ${m.small.join(', ')}`)
  return failures
}

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])

// The file on disk must be a PNG with the expected pixel size (device scale 2).
export function imageFailures(name, bytes, { width, height }) {
  if (!bytes || bytes.length < 24) return [`${name}: image is empty or truncated (${bytes?.length ?? 0} bytes)`]
  if (!bytes.subarray(0, 8).equals(PNG_SIGNATURE)) return [`${name}: not a PNG`]
  const w = bytes.readUInt32BE(16)
  const h = bytes.readUInt32BE(20)
  if (w !== width * 2 || h !== height * 2) return [`${name}: image is ${w}x${h}, expected ${width * 2}x${height * 2}`]
  return []
}
