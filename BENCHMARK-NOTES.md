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

The runs of November 2026 below used configurations that evaluation-pipeline no longer has: `pipeline-yasa-benchmark.json`,
`pipeline-yasa-library.json` and the wrapper's `--library` are in its Git history, last in commit 5b447001. Today there are
stock YASA and YASA+ (last section).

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

## YASA+ (2026-12-15)

YASA+ is YASA with the benchmark's configuration and six fixes: `misc/pipeline-yasa-plus.json` of evaluation-pipeline,
`--rules benchmark --sources roles --fix top-level,shared-source,callbacks,natives,
compiled-names,skip-broken-files`.
Of third-party packages it has
the sources and sinks of YASA's own rules and, for the roles mcp and action, the sources of the MCP SDK, fastmcp,
@actions/core and @actions/github (the entries `+` of `misc/packages.json`; the user's decision, 2026-12-16). The wrapper's
option `--packages listed` adds the entries `++`: Express, Koa, fs-extra and graceful-fs. Stock YASA is
`misc/pipeline-yasa.json`: the published rules, every switch off.

### What it changes

- **Sinks** (`--rules benchmark`): the shared list `misc/sinks.json` beside the published sinks, each function with its
  argument positions, also under the `node:` name of its module; with `--packages listed` also in fs-extra and graceful-fs.
- **Sources** (`--sources roles`): the categories of the case's roles (`misc/roles.py`) in place of the published sources.
  The published access paths of a request stay for the category remote, each `req.x` also as `request.x`. The published
  paths of browser storage, parsers (`JSON.parse`), databases and message queues have no category and are left out.
- **Library mode** (`YASA_JS_LIBRARY`, above) exactly for the category export, the CLI checker exactly for commandargs.
- **top-level** (`YASA_JS_TOP_LEVEL=1`): as published, YASA reports almost nothing in the top-level code of a file. (1) The
  pass that marks sources runs this code in the scope of `module.exports`, where a required module is not found, so its
  calls match no sink. (2) `verifyCallstackEdgeInvariant` drops every finding with an empty call stack, which top-level
  code has. Both are needed.
- **shared-source** (`YASA_SHARED_SOURCE=1`; the user's decision, 2026-12-16): a taint record keeps the first entry point as its owner, and a taint of
  another entry point is invisible. So the element of a shared source, such as `process.argv[2]`, is a source in the first
  entry point only. With the switch, a value that gets a taint drops the one of another entry point.
- **callbacks** (source rules `FuncCallCallbackParamTaintSource`): the parameters of a callback are sources: the data of
  `fs.readFile`, `process.stdin` and a request's body, the request of `createServer`, and for the role mcp the arguments
  of a tool's handler (`tool`, `registerTool`, `setRequestHandler`, fastmcp's `addTool`). With `--packages listed` also the
  request of a route or middleware of Express and the context of a middleware of Koa. The rules of a package are there when
  the project imports it. The callback runs once more with tainted parameters.
- **natives** (2026-12-15; `YASA_PROMISIFY=1` and source rules): native functions of which YASA has no model. Checked with one
  small program for each of 144 functions of the language and of Node.js, written from their documentation: `process.argv[2]`
  goes through the function to `exec`. YASA+ has 108 of them without this fix and 121 with it; none of 7 programs without a
  flow is reported. New are the callbacks of `then` and of `readline` (`line`, `question`), the stream of
  `fs.createReadStream`, `new URL`, and `util.promisify(f)`, which is the sink or source that `f` is. The callbacks of array,
  Map and Set methods (`forEach`, `map`, `filter`, `some`, `reduce`, ...) are as in stock YASA since 2026-12-16 (the user's
  decision): their rules, in YASA+ from 2026-12-15 on, gave 6 more of the 144 programs, and tainted a whole element for one
  tainted property, so `[{ a: 'safe', b: x }].forEach((o) => exec(o.a))` was a report. The 23 that stay open: these
  callbacks (6), `for await` over stdin, writes into and
  pipes to a stream, an event emitter's `emit`, the callbacks of `zlib`, the arguments of `setTimeout` and
  `process.nextTick`, generators, `bind`, `catch`, `new Map([...])`, `[...new Set()]`, `StringDecoder`, `Object.keys`,
  `unshift` and `String.raw`.
- **compiled-names** (2026-12-16, `YASA_COMPILED_NAMES=1`; the user allowed it as a trivial fix): a sink is also found in the
  call that a compiler writes, by the text of the call alone: `child_process_1.exec(x)`, `fs_1.default.readFile(x)`,
  `node_fs_1.readFile(x)`, `import_fs2.readFile(x)` and `(0, fs_1.readFile)(x)`. YASA finds these when the module is loaded with
  plain `require`, but not behind `__importStar`, `__importDefault` or `__toESM`, which it does not see through. No data is
  followed. Of 18 small programs, each with `process.argv[2]` and with an exported parameter, YASA+ finds 7 without the fix and
  18 with it. It can change 97 of the 1278 cases, by a text search in their code (`results/compiled_cases.py` of
  evaluation-pipeline). Sources keep their rule: a function's name, so `(0, fs_1.readFileSync)(p)` is no source.
- **skip-broken-files** (`YASA_REJECTED_FILES=<file>`): as published, one file that does not parse ends the analysis of the
  whole project. With the switch it is analysed as an empty file and counted as `rejectedFiles`.

Tests: `test/javascript/test-js-source-fixes.ts`. With every switch off, `taint.sarif` and the rules are byte for byte those
of 19316f6: on the 23 cases of the random sample with the first three fixes, and on 5 of them with the final build.

### Limits

- Sinks that YASA's rules cannot name: `require` and `import()` of a computed name (the rule `require` matches every call
  of a required module's function), the methods of a `FileHandle` and of inspector's `Session`.
- A rule without a module matches by the function's name alone: `.readFile(...)` of any object counts as a file read, so
  also the one of fs-extra, and for the role mcp `.tool(name, handler)` of any object in a project that imports the
  MCP SDK. The whole request or argument object is tainted.
- The published rules check every argument of `exec`, `execSync`, `spawn`, `readFileSync`, `writeFileSync` and
  `createReadStream`, so `exec('ls', { cwd: x })` is a report in YASA and YASA+.
- Code in `node_modules` is not analysed.
- Some findings of stock YASA are chance hits. In ussasasa, yypsulie11 and gomeplus-h5-proxy the source `request.url`
  matches only because YASA reads it as Egg's `this.ctx.request`; in consciousness-explorer a flow starts at a `JSON.parse`
  that has no connection to the written path.

### Sources of VS Code extensions

The sources of the role `extension` are the table `vsplugin` of `analyzers/jelly-taint/docs/sources-and-sinks.md`, the same
in all + versions (the user's decision, 2026-12-15). They were written from this table. YASA names a value by the calls and
properties that it comes from, such as `vscode.workspace.getConfiguration(x).inspect(y).workspaceValue`, so the paths of the
rules reach single fields. The parameter of a document listener and of `registerUriHandler({handleUri})` comes from a callback
rule. For the role `action`, the inputs and the fields of the event payload are the entries of `misc/packages.json`.

Test of both roles: 65 small programs, JavaScript and TypeScript, one file each: 46 pass a source to `exec`, 19 another value,
such as `inspect(key).globalValue`. Rules for the two tables found 43 of the 46 and reported 2 of the 19; with the rules
before, it was 23 and 6. Of the 43, the 7 from `getExecOutput` and the Octokit responses have no rule any more.

| Source | YASA+ | Reason |
| --- | --- | --- |
| the document of `onDidOpenTextDocument` and `onDidSaveTextDocument`, the event of `onDidChangeTextDocument`, the Uri of `handleUri` | the whole parameter, so also `languageId` or `scheme` | a callback rule marks a parameter, not its properties |
| `registerUriHandler(handler)` with an object from a variable or an instance of a class | no source | the rule reads `handleUri` from the object literal of the call |
| `commits.forEach((c) => c.message)` | no flow; `for (const c of commits)` and `commits[0]` have it | YASA gives the callback of an array method no value of the array |
| another field of an object, read in the same module as a source field | can be reported | YASA takes the taint of a property for its object when a module's value is shared |

### How the configuration was developed

The configuration follows the benchmark's sink rule (SCHEMA.md) and the roles of the cases. The causes of the fixes were
found on small programs, not on cases. Two samples of cases then showed the effect; both have packages of at most 150 source
files, a limit of 900 s per run, 2 runs at a time, on a busy machine (times are rough).

1. **Random sample**, 23 cases drawn by role (seed 20261215): 20 vulnerable with 25 sinks, 3 benign.

   | configuration | found | FP | reports |
   |---|---|---|---|
   | stock | 4 | 0 | 19 |
   | benchmark sinks and role sources | 7 | 2 | 63 |
   | and top-level, shared-source, callbacks | 7 | 2 | 65 |

   top-level alone lost 3 sinks, because the sources had `req.url` and not `request.url` (the chance hits above). The change
   from this sample: each published `req.x` is a source as `request.x` too. 2 cases reach the time limit in every
   configuration.

2. **Cases chosen by a property of their code**, from source and labels, without any tool's result: 8 cases with the role
   cli whose sink is in the top-level code of a file or in a function that it calls with `process.argv` (one version per
   package; no more packages of this size have it), 10 cases that take data from a callback's parameter in a file with a
   sink, 5 benign cases with either property; 23 sinks. Before it ran, the request of the frameworks and the arguments of MCP
   handlers were added, so that the + versions of all tools have the same sources.

   | fixes | found | top-level cases | callback cases | FP | reports |
   |---|---|---|---|---|---|
   | none | 7 | 0 | 7 | 0 | 67 |
   | callbacks | 12 | 2 | 10 | 0 | 70 |
   | callbacks, top-level | 14 | 4 | 10 | 0 | 74 |
   | callbacks, shared-source | 12 | 2 | 10 | 0 | 72 |
   | callbacks, top-level, shared-source | 14 | 4 | 10 | 0 | 75 |

   5 cases reach the time limit in every configuration (nodeload-nmickuli, dustjs, chrome-devtools-mcp, i18next-fs-backend,
   glob). Source and sink of the 14 found sinks were read: each is a real flow. These cases were chosen because they hold the
   code that the fixes concern, so the table is no estimate of the effect on the benchmark.

3. **Final configuration.** The random sample again, after the sources of `request.x`, of the frameworks and of MCP: 7 of 25
   sinks with callbacks alone and with all fixes, 2 FP, 63 and 65 reports, the same sinks as before. And the 13 cases of the
   earlier runs that ended because a file did not parse, with all four fixes: no case ends with an error any more (12 finish,
   1 reaches the time limit), 1 of their 13 sinks is found (syntax-error), no FP.
   - The 10 versions of claude-code finish, but the file that does not parse is `cli.js`, the program itself, and their 11
     sinks lie in it. 7 of them have no analysed file left; 1.0.3, 1.0.19 and 1.0.38 count as analysed for one or two
     other files, although the file with the sink is not.
   - In getcityapi, syntax-error and yargs-parser a library file, test files or a build file do not parse, and no sink lies
     in them.

4. **Without third-party packages, and natives.** The 42 cases of the two samples (900 s), without our package rules: 15 of 44
   sinks, 2 FP, 7 timeouts. With the fix natives the same 15 sinks, 2 FP and 7 timeouts, in 137.4 minutes instead of 136.8.
   One report is new, a file read in the callback of `forEach` over an array from `request.url` (gomeplus-h5-proxy), and is
   a real flow. i18next-fs-backend runs out of time in both; the two reports of its unfinished run are there only without
   the fix. The fix went in because it adds no FP, no timeout and no time, not for a higher recall on these cases.
   This was with the rules for the callbacks of array methods, which the one new report needs.

The rule for a fix, set before the second sample ran: it stays when it finds more and loses nothing, or when it changes
nothing and costs no time. callbacks stays in any case, as it carries sources that the other + versions have.
