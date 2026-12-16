/**
 * The switches of the benchmark's YASA+: YASA_JS_TOP_LEVEL, YASA_SHARED_SOURCE, YASA_REJECTED_FILES, YASA_PROMISIFY, YASA_COMPILED_NAMES and the
 * source rules FuncCallCallbackParamTaintSource and NewExprArgTaintSource. Each program runs with and without its switch; the number is the files with a finding.
 *   npx mocha --require tsx/cjs test/javascript/test-js-source-fixes.ts
 */
import { spawnSync } from 'child_process'
import { strict as assert } from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const ROOT = path.join(__dirname, '../..')
const ALL = { scopeFile: 'all', scopeFunc: 'all' }
const CP = "const cp = require('child_process');\n"
const inFunction = (body: string) => `${CP}const fs = require('fs');\nfunction f() {\n  ${body}\n}\nf();\n`
const CALLBACKS = [
  { fsig: 'readFile', callback: '-1', params: ['1'] },
  { fsig: 'createServer', callback: '-1', params: ['0'] },
  { fsig: 'on', event: 'data', receiverTainted: true, callback: '1', params: ['0'] },
  { fsig: 'get', prefix: '/', callback: '-1', params: ['0'], arity: [1, 2, 3] },
  { fsig: 'use', callback: '-1', params: ['0'], arity: [2, 3] },
  { fsig: 'route', callback: '0', property: 'handler', params: ['0'] },
]

function filesWithFinding(files: string[], env: Record<string, string>, callbacks: object[] = [], constructors: object[] = []): number {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-fixes-'))
  try {
    fs.mkdirSync(`${dir}/p`)
    files.forEach((code, i) => fs.writeFileSync(`${dir}/p/a${i}.js`, code))
    const rule = {
      checkerIds: ['taint_flow_js_input'],
      sources: {
        TaintSource: ['process.argv', 'process.stdin'].map((p) => ({ path: p, ...ALL })),
        FuncCallCallbackParamTaintSource: callbacks,
        NewExprArgTaintSource: constructors,
      },
      sinks: { FuncCallTaintSink: [{ args: ['0'], attribute: 'Test', fsig: 'child_process.exec' }] },
    }
    fs.writeFileSync(`${dir}/rules.json`, JSON.stringify([rule]))
    const args = ['--require', 'tsx/cjs', 'src/main.ts', '--sourcePath', `${dir}/p`, '--language', 'javascript']
    args.push('--checkerIds', 'taint_flow_js_input', '--ruleConfigFile', `${dir}/rules.json`, '--report', `${dir}/o`)
    const run = spawnSync(process.execPath, args, {
      cwd: ROOT,
      env: { ...process.env, YASA_JS_TOP_LEVEL: '0', YASA_SHARED_SOURCE: '0', YASA_JS_LIBRARY: '0', YASA_PROMISIFY: '0', YASA_COMPILED_NAMES: '0', ...env },
    })
    assert(fs.existsSync(`${dir}/o/scan_summary.json`), String(run.stderr))
    if (!fs.existsSync(`${dir}/o/report.sarif`)) return 0
    const { results } = JSON.parse(fs.readFileSync(`${dir}/o/report.sarif`, 'utf8')).runs[0]
    return new Set(results.map((r: any) => r.locations[0].physicalLocation.artifactLocation.uri)).size
  } finally {
    fs.rmSync(dir, { recursive: true })
  }
}

describe('source fixes of YASA+', function () {
  this.timeout(60000)

  for (const [name, code] of [
    ['a call of a required module', `${CP}cp.exec('ls ' + process.argv[2]);\n`],
    ['a top-level variable', `${CP}const a = process.argv[2];\ncp.exec(a);\n`],
    ['a destructured function', "const { exec } = require('child_process');\nexec(process.argv[2]);\n"],
  ])
    it(`YASA_JS_TOP_LEVEL: ${name}`, () => {
      assert.equal(filesWithFinding([code], {}), 0)
      assert.equal(filesWithFinding([code], { YASA_JS_TOP_LEVEL: '1' }), 1)
    })

  it('YASA_SHARED_SOURCE: process.argv[2] in three files', () => {
    const files = Array(3).fill(inFunction("cp.exec('ls ' + process.argv[2]);"))
    assert.equal(filesWithFinding(files, {}), 1)
    assert.equal(filesWithFinding(files, { YASA_SHARED_SOURCE: '1' }), 3)
  })

  for (const [name, body] of [
    ['the data of fs.readFile', "fs.readFile('a', 'utf8', (err, d) => { cp.exec('ls ' + d); });"],
    ['a named callback', "fs.readFile('a', 'utf8', got); function got(err, d) { cp.exec('ls ' + d); }"],
    ['the data of process.stdin', "process.stdin.on('data', (d) => { cp.exec('ls ' + d); });"],
    ['a request of any name', "require('http').createServer((q, s) => { cp.exec('ls ' + q.url); });"],
    [
      'the body of a request',
      "require('http').createServer((q, s) => { let b = ''; q.on('data', (c) => { b += c; }); q.on('end', () => cp.exec(b)); });",
    ],
    ['a route handler (prefix)', "app.get('/x', { schema: {} }, async (r, reply) => { cp.exec('ls ' + r.query.a); });"],
    ['a middleware (arity)', "app.use((r, s, next) => { cp.exec('ls ' + r.url); next(); });"],
    ['a handler in an object (property)', "s.route({ path: '/x', handler: (r, h) => { cp.exec('ls ' + r.query.a); } });"],
  ])
    it(`callback parameters: ${name}`, () => {
      assert.equal(filesWithFinding([inFunction(body)], {}), 0)
      assert.equal(filesWithFinding([inFunction(body)], {}, CALLBACKS), 1)
    })

  it('callback parameters: other parameters and emitters stay untainted', () => {
    const body = [
      "fs.readFile('a', (err, d) => { cp.exec('ls ' + err); });",
      "require('other').load('a', (err, d) => { cp.exec('ls ' + d); });",
      "require('other').emitter.on('data', (d) => { cp.exec('ls ' + d); });",
      "app.get('/x', (r, s) => { cp.exec('ls ' + s.locals); });",
      "map.get('key', (a) => { cp.exec('ls ' + a); });",
      "lib.use((a) => { cp.exec('ls ' + a); });",
    ]
    assert.equal(filesWithFinding(body.map(inFunction), {}, CALLBACKS), 0)
  })

  it('callback parameters: a callback that makes its call again ends', () => {
    const body = "fs.readFile('a', function next(err, d) { cp.exec(d); fs.readFile(d, next); });"
    assert.equal(filesWithFinding([inFunction(body)], {}, CALLBACKS), 1)
  })

  for (const [name, value] of [
    ['an array', '[process.argv[2]].forEach((x) => { cp.exec(x); });'],
    ['a promise', 'Promise.resolve(process.argv[2]).then((x) => x).then((x) => { cp.exec(x); });'],
  ])
    it(`callback parameters: the callback of a method of ${name} with a tainted value`, () => {
      const rules = ['forEach', 'then'].map((fsig) => ({ fsig, receiverTainted: true, callback: '0', params: ['0'] }))
      assert.equal(filesWithFinding([inFunction(value)], {}), 0)
      assert.equal(filesWithFinding([inFunction(value)], {}, rules), 1)
      assert.equal(filesWithFinding([inFunction(value.replace('process.argv[2]', "'x'"))], {}, rules), 0)
    })

  it('NewExprArgTaintSource: new URL of a tainted argument', () => {
    const body = (a: string) => inFunction(`cp.exec(new URL(${a}).pathname);`)
    assert.equal(filesWithFinding([body('process.argv[2]')], {}), 0)
    assert.equal(filesWithFinding([body('process.argv[2]')], {}, [], [{ fsig: 'URL' }]), 1)
    assert.equal(filesWithFinding([body("'http://x'")], {}, [], [{ fsig: 'URL' }]), 0)
  })

  it('YASA_PROMISIFY: util.promisify of a sink', () => {
    const body = (f: string) => inFunction(`const e = require('util').promisify(${f}); e(process.argv[2]);`)
    assert.equal(filesWithFinding([body('cp.exec')], {}), 0)
    assert.equal(filesWithFinding([body('cp.exec')], { YASA_PROMISIFY: '1' }), 1)
    assert.equal(filesWithFinding([body('fs.stat')], { YASA_PROMISIFY: '1' }), 0)
  })

  for (const [variable, call, found] of [
    ['child_process_1', '(0, child_process_1.exec)', 1],
    ['child_process_1', 'child_process_1.exec', 1],
    ['child_process_1', 'child_process_1.default.exec', 1],
    ['node_child_process_1', '(0, node_child_process_1.exec)', 1],
    ['import_child_process2', 'import_child_process2.default.exec', 1],
    ['child_process_2_1', 'child_process_2_1.exec', 0],
    ['my_child_process_1', '(0, my_child_process_1.exec)', 0],
    ['child_process_1', '(0, child_process_1.execute)', 0],
    ['child_process_1', 'child_process_1.other.exec', 0],
  ] as const)
    it(`YASA_COMPILED_NAMES: ${call}(x) is ${found ? 'a' : 'no'} sink`, () => {
      const code = `const ${variable} = __importStar(require('x'));\nfunction f() { ${call}(process.argv[2]); }\nf();\n`
      assert.equal(filesWithFinding([code], {}), 0)
      assert.equal(filesWithFinding([code], { YASA_COMPILED_NAMES: '1' }), found)
    })

  it('YASA_REJECTED_FILES: a file that does not parse is left out, and the others are analysed', () => {
    const list = path.join(os.tmpdir(), `yasa-rejected-${process.pid}.txt`)
    const files = [inFunction("cp.exec('ls ' + process.argv[2]);"), 'function ( { broken']
    try {
      assert.equal(filesWithFinding(files, { YASA_REJECTED_FILES: list }), 1)
      assert.match(fs.readFileSync(list, 'utf8'), /a1\.js\n$/)
    } finally {
      fs.rmSync(list, { force: true })
    }
  })
})
