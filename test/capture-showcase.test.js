// The showcase capture runs from this repo alone: it imports the exact pinned
// playwright dev dependency, and its no-scroll and image checks fail when they
// should. The browser run itself is documented in docs/media/README.md.
import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { DEFAULT_OUT, DEFAULT_SIZES, imageFailures, layoutFailures, parseArgs, shotName } from '../scripts/showcase-checks.mjs'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const read = rel => readFileSync(fileURLToPath(new URL(`../${rel}`, import.meta.url)), 'utf8')

test('playwright is an exact pinned dev dependency that matches the lockfile', () => {
  const pkg = JSON.parse(read('package.json'))
  const lock = JSON.parse(read('package-lock.json'))
  const pinned = pkg.devDependencies?.playwright
  assert.match(pinned ?? '', /^\d+\.\d+\.\d+$/, 'playwright must be an exact version, no range')
  assert.equal(pkg.dependencies?.playwright, undefined)
  assert.equal(lock.packages[''].devDependencies.playwright, pinned)
  assert.equal(lock.packages['node_modules/playwright'].version, pinned)
  assert.equal(lock.packages['node_modules/playwright'].dev, true)
  assert.equal(pkg.scripts['capture:showcase'], 'node scripts/capture-showcase.mjs')
})

test('capture script imports playwright from this repo only', () => {
  assert.match(read('scripts/capture-showcase.mjs'), /^import \{ chromium \} from 'playwright'$/m)
  for (const file of ['scripts/capture-showcase.mjs', 'scripts/showcase-checks.mjs']) {
    const src = read(file)
    for (const banned of [/PLAYWRIGHT_MODULE/, /NODE_PATH/, /createRequire/, /import\(/, /\.\.\/\.\.\//, /process\.env/]) {
      assert.doesNotMatch(src, banned, `${file} must not use ${banned}`)
    }
  }
  // After npm ci the bare specifier resolves inside this repo at the pinned version.
  const resolved = fileURLToPath(import.meta.resolve('playwright'))
  assert.ok(resolved.startsWith(path.join(ROOT, 'node_modules', 'playwright') + path.sep), resolved)
  const installed = JSON.parse(readFileSync(path.join(ROOT, 'node_modules', 'playwright', 'package.json'), 'utf8')).version
  assert.equal(installed, JSON.parse(read('package.json')).devDependencies.playwright)
})

test('bad arguments exit 2 before starting a server or a browser', () => {
  for (const args of [['--bogus'], ['--out', '--size', '390x844'], ['--size', '0x0']]) {
    const run = spawnSync(process.execPath, ['scripts/capture-showcase.mjs', ...args], { cwd: ROOT, encoding: 'utf8', timeout: 60000 })
    assert.equal(run.status, 2, `${args.join(' ')}: ${run.stderr}`)
    assert.match(run.stderr, /^usage: capture-showcase\.mjs/)
  }
})

const fits = { scrollWidth: 390, innerWidth: 390, scrollHeight: 844, innerHeight: 844, clipped: [], small: [], headerOverflow: [], theme: 'dark', scheme: 'dark' }

test('layout check passes a page that fits the viewport', () => {
  assert.deepEqual(layoutFailures('x.png', fits), [])
})

test('a fitting page still fails on header overflow or the wrong rendered theme', () => {
  const light = { ...fits, theme: 'light', scheme: 'light' }
  assert.deepEqual(layoutFailures('x.png', light, 'light'), [])
  assert.match(layoutFailures('x.png', { ...fits, headerOverflow: ['sc-claim'] }).join(), /header.*sc-claim/)
  assert.match(layoutFailures('x.png', fits, 'light').join(), /expected light/)
  assert.match(layoutFailures('x.png', { ...light, scheme: 'dark' }, 'light').join(), /expected light/)
})

test('layout check fails on vertical or sideways viewport overflow', () => {
  assert.match(layoutFailures('x.png', { ...fits, scrollHeight: 845 }).join(), /scrolls vertically \(845 > 844\)/)
  assert.match(layoutFailures('x.png', { ...fits, scrollWidth: 391 }).join(), /scrolls sideways \(391 > 390\)/)
  assert.match(layoutFailures('x.png', { ...fits, clipped: ['sc-card'] }).join(), /clipped content in sc-card/)
  assert.match(layoutFailures('x.png', { ...fits, small: ['Approve'] }).join(), /under 44px: Approve/)
})

function png(width, height) {
  const b = Buffer.alloc(33)
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(b)
  b.writeUInt32BE(width, 16)
  b.writeUInt32BE(height, 20)
  return b
}

test('image check needs a nonempty PNG at device scale 2', () => {
  const size = { width: 390, height: 844 }
  assert.deepEqual(imageFailures('x.png', png(780, 1688), size), [])
  assert.match(imageFailures('x.png', Buffer.alloc(0), size).join(), /empty or truncated \(0 bytes\)/)
  assert.match(imageFailures('x.png', Buffer.alloc(40), size).join(), /not a PNG/)
  assert.match(imageFailures('x.png', png(390, 844), size).join(), /expected 780x1688/)
})

test('arguments choose the output folder and sizes, defaults stay on docs/media', () => {
  assert.deepEqual(parseArgs([]), { out: DEFAULT_OUT, sizes: DEFAULT_SIZES, theme: 'dark' })
  assert.ok(DEFAULT_OUT.replaceAll('\\', '/').endsWith('/docs/media/'))
  const opts = parseArgs(['--out', 'proof', '--size', '390x500', '--size', '800x600'])
  assert.equal(opts.out, path.resolve('proof'))
  assert.deepEqual(opts.sizes, [{ width: 390, height: 500 }, { width: 800, height: 600 }])
  assert.deepEqual(parseArgs(['--size', '390x500', '--size', '390x500']).sizes, [{ width: 390, height: 500 }])
  assert.deepEqual(DEFAULT_SIZES.map(shotName), ['showcase-1600x1000@2x.png', 'showcase-1440x900@2x.png', 'showcase-390x844@2x.png'])
  for (const bad of [['--out'], ['--out', '--size'], ['--size', '390'], ['--size', 'axb'], ['--size', '000x000'], ['--size', '9999x9999'], ['--size', '100x844'], ['--full-page']]) {
    assert.throws(() => parseArgs(bad), /usage/)
  }
})

test('light captures have distinct names and retain custom viewport sizes', () => {
  const { theme, sizes } = parseArgs(['--theme', 'light', '--size', '768x1024'])
  assert.equal(theme, 'light')
  assert.deepEqual(sizes, [{ width: 768, height: 1024 }])
  assert.equal(shotName({ ...sizes[0], theme }), 'showcase-light-768x1024@2x.png')
  assert.equal(shotName({ ...sizes[0], theme: 'dark' }), 'showcase-768x1024@2x.png')
  assert.throws(() => parseArgs(['--theme']), /usage/)
  assert.throws(() => parseArgs(['--theme', 'auto']), /usage/)
})
