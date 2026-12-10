# YASA on the unified taint benchmark

## Paper

Yayi Wang, Shenao Wang, Jian Zhao, Shaosen Shi, Ting Li, Yan Cheng, et al., "YASA: Scalable Multi-Language Taint
Analysis on the Unified AST at Ant Group", FSE 2026 Industry Track, arXiv:2601.17390 (v2, 2026-04-02).

- One intermediate representation for all languages: the Unified AST (UAST, 54 node types). Language frontends
  (YASA-UAST parsers) convert each language's AST to it; for JavaScript/TypeScript the parser is Babel (in process).
- One analyzer over the UAST: symbolic interpretation with context-, path-, field- and flow-sensitive point-to
  analysis, plus language-specific handlers (19 for JavaScript, e.g. prototype dispatch and promise propagation).
- Taint checkers are plugins: basic propagation rules plus framework-specific checkers that give entry points and
  sources. JavaScript checkers: Node.js (plain), Express, Egg.js (Egg's module addressing and routing, sources such as
  `this.ctx.request`).
- Evaluation: xAST micro-benchmark (Ant Group). JavaScript: 118/134 soundness cases (88%) and 35/49 completeness
  cases (71%), better than ODGen (60, 19), DoubleX (32, 15), CodeQL (88, 25) and Joern (79, 18). Deployment at Ant
  Group: 7.3K applications, 314 reported taint paths, 92 confirmed 0-day vulnerabilities; for JavaScript the reported
  classes are HPE (privilege escalation, 55 paths, 11 confirmed) and SSRF (13 paths, 5 confirmed). Speed: 31.8 KLOC/min
  on average, 9.2 KLOC/min for JavaScript (20 applications, 562 KLOC, 182.5 s each).
- The paper does not evaluate SecBench.js or other Node.js package benchmarks (it says they are biased by predefined
  taint specifications).

## Artifact

- Engine: https://github.com/antgroup/YASA-Engine, commit 59d2234 (2026-11-03, YASA version 0.3.3
  in its scan summary), in `analyzers/yasa`. Setup: `npm install --ignore-scripts --package-lock=false`, then `npx tsc` (writes
  `dist/`). Node.js 22.
- Run: `node dist/main.js --sourcePath <dir> --language javascript --checkerIds <ids> --ruleConfigFile <json>
  --report <dir>`. The analyzer is detected (EggAnalyzer for an Egg.js project, else JavaScriptAnalyzer).

## JavaScript entry and source model

- The project is a folder: every `.js/.ts/.mjs/.cjs` file, without `node_modules`, `*.test.*`, `*.d.ts` and
  `public/`. Code in `node_modules` is not analysed: a required package is an opaque object. `.jsx/.tsx` files are not
  loaded.
- Entry points (`taint_flow_js_input`, entry point mode SELF_COLLECT): each file (from its first statement) and each
  function that no other function calls (call-graph boundary). There is no entry file: YASA analyses the whole folder.
- Sources are access paths of the rule file (`rule_config_js.json`, `TaintSource`): `req.query`, `req.body`,
  `req.params`, `req.url`, `req.headers`, `ctx.query`, `ctx.request.body`, `this.ctx.*`, `process.argv`, `process.env`,
  `JSON.parse`, `location.*`, `redis.get`, ... The parameters of an entry function are not sources. So YASA has no
  library mode: the parameters of a package's exported functions are not attacker input.
- The Express checker adds route handlers (`app.get(...)`) as entry points; the Egg checker Egg controllers; the
  Node.js CLI checker (`taint_flow_nodejs_cli_input`, rule file `rule_config_nodejs_cli.json`) marks `process.argv`
  and the results of minimist, mri, arg, commander and yargs in files with CLI evidence (bin/cli path, shebang,
  package.json bin or scripts).
- Sinks are function names (`fsig`) with tainted argument positions. JavaScript rules for the benchmark classes:
  `child_process.exec`, `child_process.spawn`, `child_process.execSync`, `exec`, `execSync`, `shelljs.exec`
  (+ `spawnSync` in the CLI rules); `eval`, `vm.runIn*Context`, `vm2.VM.run`, `node-serialize.unserialize`;
  `fs.readFileSync`, `fs.writeFileSync`, `fs.createReadStream`, `rimraf`, `ssh2-sftp-client.get/put`, `res.sendFile`,
  `express.static`. Not in the rules: async `fs.readFile`/`writeFile` and the other `fs` functions, `execFile`,
  `fork`, `Function`. Other rules: SSRF, SQL, template, XSS, log, response.
- No time limit for a JavaScript analysis (the entry point and scan time-outs are for Java only); a memory guard per
  entry point (V8 heap growth).

## Output format

`<report>/report.sarif` (SARIF 2.1-like): one result per finding with `sinkInfo.sinkRule` (the rule's `fsig`),
`sinkInfo.sinkAttribute` (`NodejsExec`, `NodejsCommandInjection`, `NodejsPathTraversal`, `NodejsFileOperator`, ...),
`entrypoint`, `codeFlows` (source, steps, sink, each with file, line and column) and `locations[0]`: the sink call
(absolute file, 1-based line and column of the call node and its end). `scan_summary.json` holds the counts (files,
lines, entry points, marked sources, matched sinks, findings, times).

## Benchmark run (misc/taint/yasa_wrapper.py, misc/taint/pipeline-yasa.json)

- One run per case over `package/`, with the four JavaScript taint checkers and their published rule files; 10 GB
  memory (V8 heap 9 GB), 2880 s.
- A finding counts by its rule: `child_process.*`/`exec`/`execSync`/`spawnSync`/`shelljs.exec` command-injection,
  `eval`/`Function`/`vm*`/`node-serialize.unserialize` code-injection, `fs.*`/`rimraf`/`res.sendFile`/
  `express.static`/`ssh2-sftp-client.*` path-traversal. The location is the sink call (`locations[0]`).
- `--rules benchmark` (misc/taint/pipeline-yasa-benchmark.json) adds the benchmark's sink functions to the rules: every
  path function of `fs` (also `fs.promises`, `fs/promises`, `node:fs`, `fs-extra`, `graceful-fs`), all of
  `child_process`, `Function` and `vm`. A sink rule `require` matches every call of a required module's function, so
  it is not added.

## Results (2026-11-27)

Runs on node2 (dgx059), 8 processes each, both at the same time: `results/yasa-2026-11-26` (published rules, 933 min
wall, 99.9 h case time, median 7 s) and `results/yasa-benchmark-2026-11-26` (benchmark rules, 1097 min wall, 139.4 h,
median 10 s); `misc/taint/dataset.json` (1066 tasks, 1063 cases with ground truth, 1161 vulnerabilities, 1735 sinks).
Scorer misc/taint/precision_recall.py; jelly = `taint-unified-3c4bef87-2026-11-23`, FAST = `fast-unified-2026-11-23`
(as published), FAST babel = `fast-babel-combined-2026-11-26` (with Wenyuan's fixes).

| tool | all cases: found / 1735 | recall | precision | completed cases: recall | precision |
|---|---|---|---|---|---|
| YASA, published rules | 203 | 11.7% | 72.3% | 14.4% (912 cases) | 73.8% |
| YASA, benchmark rules | 428 | 24.7% | 54.1% | 30.6% (911 cases) | 55.0% |
| jelly-taint | 885 | 51.0% | 38.5% | 68.5% (857 cases) | 38.5% |
| FAST (published) | 281 | 16.2% | 68.7% | 20.6% (801 cases) | 69.2% |
| FAST (babel fixes) | 288 | 16.6% | 69.1% | 34.1% (596 cases) | 69.9% |

Cases completed by jelly, FAST (published) and both YASA runs (614 cases, 910 sinks): YASA 15.6% / 75.3%, YASA benchmark
rules 37.0% / 58.2%, jelly 71.3% / 50.1%, FAST 30.3% / 69.7%.

Failures (published / benchmark rules): timeout 97 / 132, V8 heap out of memory 38 / 4, YASA Babel transform crash
(`Noop` as assignment target) 10 / 10, parse error 6 / 6, case folder missing 3 / 3; no case without files. The 48 cases
out of memory in the published run time out (44) or run out of memory (4) in the benchmark run: the same cases fail.

Missed sinks on completed cases (published rules, 1193): sink in node_modules 261, sink function not in the published
rules 226, source model 433 (library-only case 246, no source marked in the case 187), sources marked but sink not
reached 269, sink file not loaded 4.

## Library mode (2026-11-28)

YASA branch `library-mode` (analyzers/yasa, commit cf221b9): with `YASA_JS_LIBRARY=1` the exported functions of the
project's modules are entry points and their parameters are sources. Wrapper `--library` (for a case with a role other
than cli), pipeline `misc/taint/pipeline-yasa-library.json` (benchmark rules + library mode, 19 processes on node2):
`results/yasa-library-2026-11-28`, 554 min wall, 164.5 h case time, median 14 s.

| | all cases: found / 1735 | recall | precision | completed: recall | completed by all five runs (601 cases): recall / precision |
|---|---|---|---|---|---|
| YASA, benchmark rules + library mode | 750 | 43.2% | 48.7% | 55.3% (882 cases) | 62.7% / 51.4% |
| YASA, benchmark rules | 428 | 24.7% | 54.1% | 30.6% | 37.5% / 58.2% |
| jelly-taint | 885 | 51.0% | 38.5% | 68.5% | 72.4% / 50.4% |

Failures: timeout 161, V8 heap out of memory 4, Babel transform crash 10, parse error 6, case folder missing 3.
With the same sources and sinks, YASA's precision is jelly's: 50.2% against 48.3% (763 cases completed by jelly and the
YASA runs), 63.7% against 61.0% without the path checks (stat, exists, lstat, realpath).
Missed sinks on completed cases (601): sink in node_modules 250, library-only case with the sink not reached 155
(e.g. forEach over a parameter, methods that a constructor puts on `this`), application/cli/mcp case with sources
marked and the sink not reached 184, no source marked 8, sink file not loaded 4.
