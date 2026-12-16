import type { CallInfo } from '../../../engine/analyzer/common/call-args'

// checker加载逻辑重构后可打开，让stc不要用
const _ = require('lodash')
const Rules = require('../../common/rules-basic-handler')
const IntroduceTaint = require('../common-kit/source-util')
const IntroduceTaintForJs = require('./source-util-for-egg')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const constValue = require('../../../util/constant')
const commonUtil = require('../../../util/common-util')
const loader = require('../../../util/loader')
const { matchSinkAtFuncCall } = require('../common-kit/sink-util')
const { getOrBuildCallInfo } = require('../common-kit/call-info-util')
const QidUnifyUtil = require('../../../util/qid-unify-util')
const TaintChecker = require('../taint-checker')
const config = require('../../../config')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const { handleException } = require('../../../engine/analyzer/common/exception-handler')

const completeEntryPoint = require('../common-kit/entry-points-util')
const CurrentEntryPoint = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')

const TAINT_TAG_NAME_JS_TAINT = 'JS_INPUT'
const LIBRARY_EXPORT_ATTRIBUTE = 'jsLibraryExport'

/**
 * YASA_COMPILED_NAMES=1: the call of a module's function as compilers write it, by its text alone, as <module>.<function>
 * with the module as moduleVariable gives it: child_process_1.exec(x), fs_1.default.readFile(x), node_fs_1.readFile(x),
 * import_fs2.readFile(x) and (0, fs_1.readFile)(x). Undefined for a call without such a mark.
 * @param callee
 */
function compiledName(callee: any): string | undefined {
  const comma = callee?.type === 'Sequence'
  const call = comma ? callee.expressions?.at(-1) : callee
  if (call?.type !== 'MemberAccess' || call.computed || !call.property?.name) return undefined
  const ofDefault = call.object?.type === 'MemberAccess' && call.object.property?.name === 'default'
  const variable = (ofDefault ? call.object.object : call.object)?.name
  const [, prefix, name, number] = /^((?:import_)?(?:node_)?)(\w+?)(_\d+|(?<=^import_\w+?)\d+)?$/.exec(variable ?? '') ?? []
  return name && (comma || ofDefault || prefix || number) ? `${name}.${call.property.name}` : undefined
}

/**
 * The module of a rule as a compiler names its variable: node:fs.readFile -> fs.readFile, fs/promises.readFile ->
 * promises.readFile, child_process.exec, fs-extra.readFile -> fs_extra.readFile
 * @param fsig
 */
function moduleVariable(fsig: string): string {
  const dot = fsig.lastIndexOf('.')
  const name = fsig.slice(0, Math.max(dot, 0)).replace(/^node:/, '')
  return `${/^fs[/.]promises$/.test(name) ? 'promises' : name.replace(/\W/g, '_')}${fsig.slice(dot)}`
}

/**
 *
 */
class JsTaintChecker extends TaintChecker {
  /** the callbacks that introduceTaintAtCallbackParams runs now, so that a callback that makes its call again stops */
  private readonly runningCallbacks = new Set<any>()

  /**
   *
   * @param resultManager
   */
  constructor(resultManager: any, checkerId = 'taint_flow_js_input') {
    super(resultManager, checkerId)
    this.entryPoints = []
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    const { topScope, fileManager } = analyzer
    this.prepareEntryPoints(analyzer, topScope, fileManager)
    analyzer.entryPoints.push(...this.entryPoints)
    this.addSourceTagForSourceScope(TAINT_TAG_NAME_JS_TAINT, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME_JS_TAINT, this.checkerRuleConfigContent)
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtIdentifier(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, info.res, this.sourceScope.value)
  }

  /**
   *
   * @param analyzer
   * @param node
   * @param scope
   * @param state
   * @param info
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    IntroduceTaintForJs.introduceTaintAtMemberAccess(info.res, this.sourceScope.value, node)
  }

  /** set entry points for javascript application's taint check
   *
   * @param analyzer
   * @param topScope
   * @param fileManager
   */
  prepareEntryPoints(analyzer: any, topScope: any, fileManager: any) {
    const { entrypoints: ruleConfigEntryPoints } = this.checkerRuleConfigContent
    if (config.entryPointMode !== 'SELF_COLLECT') {
      // 自定义source入口方式，并根据入口自主加载source
      const prepareEntryPointList = []
      if (!_.isEmpty(ruleConfigEntryPoints)) {
        prepareEntryPointList.push(...ruleConfigEntryPoints)
      }
      if (!_.isEmpty(prepareEntryPointList)) {
        for (const entrypoint of prepareEntryPointList) {
          try {
            let filepath = entrypoint.filePath
            filepath = filepath.startsWith('/') ? filepath.slice(1) : filepath
            const arr = loader.getFilePathProperties(filepath, { caseStyle: 'lower' })
            // const arr = filepath.split("/").filter(str => str !== "").map(str => str.split(".").shift());
            let fieldT = topScope
            arr.forEach((path: any) => {
              fieldT = fieldT?.members?.get(path)
            })
            if (!fieldT || fieldT.vtype === 'undefine') {
              for (const mod of topScope.context.modules.members.keys()) {
                if (
                  mod.includes(entrypoint.filePath) &&
                  topScope.context.modules.members.get(mod)?.ast?.node?.type === 'CompileUnit'
                ) {
                  fieldT = topScope.context.modules.members.get(mod)
                  break
                }
              }
            }

            if (entrypoint.functionName) {
              const func = entrypoint.functionName
              const valExport = fieldT
              const entryPointSymVal = commonUtil.getFclosFromScope(valExport, func)
              if (entryPointSymVal?.vtype !== 'fclos') {
                continue
              }

              // const argValues = []
              const entryPoint = new EntryPoint(constValue.ENGIN_START_FUNCALL)
              entryPoint.scopeVal = entryPointSymVal.parent
              // entryPoint.argValues = argValues
              entryPoint.functionName = entrypoint.functionName
              entryPoint.filePath = entrypoint.filePath
              entryPoint.attribute = entrypoint.attribute
              entryPoint.entryPointSymVal = entryPointSymVal
              this.entryPoints.push(entryPoint)
            } else {
              if (!fieldT.ast.node || fieldT.ast.node.type !== 'CompileUnit') continue
              const entryPoint = new EntryPoint(constValue.ENGIN_START_FILE_BEGIN)
              entryPoint.scopeVal = fieldT
              entryPoint.argValues = undefined
              entryPoint.functionName = undefined
              entryPoint.filePath = fieldT?.ast?.node?.loc?.sourcefile
              entryPoint.attribute = entrypoint.attribute
              entryPoint.packageName = undefined
              entryPoint.entryPointSymVal = fieldT
              this.entryPoints.push(entryPoint)
            }
          } catch (e: any) {
            handleException(
              e,
              '[js-taint-checker]An Error Occurred in custom entrypoint',
              '[js-taint-checker]An Error Occurred in calcel custom entrypoint'
            )
          }
        }
      }
    }

    // library mode (YASA_JS_LIBRARY=1): the exported functions of the project's modules are entry points whose
    // parameters are sources, before the call-graph entry points so that these skip the same functions
    if (process.env.YASA_JS_LIBRARY === '1' && config.entryPointMode !== 'ONLY_CUSTOM') {
      this.entryPoints.push(...this.collectLibraryExportEntryPoints(topScope))
    }

    // 使用callgraph边界+file作为entrypoint
    if (config.entryPointMode !== 'ONLY_CUSTOM') {
      const fullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
      fullCallGraphFileEntryPoint.makeFullCallGraph(analyzer)
      const fullCallGraphEntrypoint = fullCallGraphFileEntryPoint.getAllEntryPointsUsingCallGraph(
        analyzer.ainfo?.callgraph,
        analyzer
      )
      const fullFileEntrypoint = fullCallGraphFileEntryPoint.getAllFileEntryPointsUsingFileManager(analyzer)
      this.entryPoints.push(...fullCallGraphEntrypoint)
      this.entryPoints.push(...fullFileEntrypoint)
    }
  }

  /**
   * library mode: the functions that a module of the project exports (module.exports, its properties, the
   * prototype methods and static members of an exported function or class), as entry points
   * @param topScope
   */
  collectLibraryExportEntryPoints(topScope: any): any[] {
    const seen = new Set<string>()
    const out: any[] = []
    const add = (f: any) => {
      // module.exports = function (...): processModule gives the exported value the module's AST; its function
      // definition stays in ast.fdef, so the entry point is a copy of the value with that definition as its node
      if (f?.ast?.node?.type === 'CompileUnit' && f.ast.fdef?.type === 'FunctionDefinition') {
        const fdef = f.ast.fdef
        f = f.clone()
        f.ast = fdef
      }
      const loc = f?.ast?.node?.loc
      if (!loc?.sourcefile || !Array.isArray(f.ast.node.parameters)) return
      const key = JSON.stringify(loc)
      if (seen.has(key)) return
      seen.add(key)
      const entryPoint = completeEntryPoint(f)
      entryPoint.attribute = LIBRARY_EXPORT_ATTRIBUTE
      out.push(entryPoint)
    }
    const visit = (v: any, depth: number) => {
      if (!v || depth > 2) return
      if (v.vtype === 'union') {
        v.value?.forEach((u: any) => visit(u, depth))
        return
      }
      if (v.vtype === 'fclos') add(v)
      if (typeof v.members?.entries !== 'function') return
      for (const [name, member] of v.members.entries()) {
        visit(member, name === 'prototype' ? depth : depth + 1)
      }
    }
    for (const [, exported] of topScope.context.modules.members.entries()) {
      if (exported?.node_module) continue // a module that the project requires but does not hold
      visit(exported, 0)
    }
    return out
  }

  /**
   * library mode: the parameters of an exported function are sources
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtSymbolInterpretOfEntryPointBefore(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (config.analyzer !== 'JavaScriptAnalyzer') return
    const entryPoint = CurrentEntryPoint.getCurrentEntryPoint()
    if (entryPoint?.attribute !== LIBRARY_EXPORT_ATTRIBUTE) return
    const fclos = entryPoint.entryPointSymVal
    for (const para of fclos?.ast?.node?.parameters ?? []) {
      // para.id (the Identifier), as the analyzer evaluates the arguments of an entry point
      const argv = analyzer.processInstruction(fclos, para.id || para, state)
      IntroduceTaint.markTaintSource(argv, { path: para, kind: TAINT_TAG_NAME_JS_TAINT })
    }
  }

  /**
   *

   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    const { fclos, callInfo } = info
    const funcCallArgTaintSource = this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    IntroduceTaint.introduceFuncArgTaintByRuleConfig(fclos?.object, node, callInfo, funcCallArgTaintSource)
    this.checkSinkAtFunctionCall(node, fclos, callInfo, state)
    this.checkByFieldMatch(node, fclos, callInfo, scope, state)
  }

  /**
   * FunctionCallAfter trigger
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    const { fclos, ret } = info
    const funcCallReturnValueTaintSource = this.checkerRuleConfigContent.sources?.FuncCallReturnValueTaintSource

    IntroduceTaint.introduceTaintAtFuncCallReturnValue(fclos, node, ret, funcCallReturnValueTaintSource)
    if (process.env.YASA_PROMISIFY === '1') {
      const native = fclos?.getMisc?.('promisified')
      if (native && funcCallReturnValueTaintSource?.some((rule: any) => rule.fsig === native.split('.').pop()))
        IntroduceTaint.markTaintSource(ret, { path: node, kind: TAINT_TAG_NAME_JS_TAINT })
      if (/^(node:)?util(\.default)?\.promisify$/.test(QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(fclos?.qid ?? ''))) {
        const name = QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(info.callInfo?.callArgs?.args?.[0]?.value?.qid ?? '')
        if (name) ret.setMisc('promisified', name.replace('.default.', '.'))
      }
    }
    this.introduceTaintAtCallbackParams(analyzer, scope, node, state, info.callInfo?.callArgs?.receiver)
  }

  /**
   * The source rules FuncCallCallbackParamTaintSource: a call that matches fsig (a name without a dot matches a method
   * of any object) gives its callback tainted parameters, so the callback runs once more with them.
   *   callback         the position of the callback among the arguments, counted from the end when negative
   *   params           the positions of the tainted parameters of the callback
   *   property         the callback is this property of that argument ({ execute: ... }), optional
   *   event            the value of the first argument (the event of an on call), optional
   *   prefix           the start of the first argument (the "/" of a route), optional
   *   arity            the numbers of parameters that the callback may have, optional
   *   receiverTainted  true: only when the object of the call is tainted (a request, whose body its listeners get)
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param receiver the object of the call
   */
  introduceTaintAtCallbackParams(analyzer: any, scope: any, node: any, state: any, receiver: any) {
    const rules = this.checkerRuleConfigContent.sources?.FuncCallCallbackParamTaintSource
    if (_.isEmpty(rules) || !Rules.getPreprocessReady()) return
    const { callee } = node
    for (const rule of rules) {
      const path = rule.fsig.split('.')
      const named = path.length === 1 && callee?.type === 'MemberAccess' ? callee.property : callee
      if (!named || !Rules.matchField(named, path, path.length - 1)) continue
      if (rule.event && node.arguments[0]?.value !== rule.event) continue
      if (rule.prefix && !String(node.arguments[0]?.value).startsWith(rule.prefix)) continue
      if (rule.receiverTainted && !receiver?.taint?.isTaintedRec) continue
      let arg = node.arguments.at(Number(rule.callback))
      if (rule.property)
        arg = arg?.properties?.find((p: any) => (p.key?.name ?? p.key?.value) === rule.property)?.value
      const callback = arg && analyzer.processInstruction(scope, arg, state)
      const fdef = callback?.ast?.fdef
      if (callback?.vtype !== 'fclos' || fdef?.type !== 'FunctionDefinition' || this.runningCallbacks.has(fdef)) continue
      if (rule.arity && !rule.arity.includes(fdef.parameters.length)) continue
      const values = fdef.parameters.map((para: any, i: number) => {
        const value = analyzer.processInstruction(callback, para.id || para, state)
        if (rule.params.includes(String(i))) IntroduceTaint.markTaintSource(value, { path: para, kind: TAINT_TAG_NAME_JS_TAINT })
        return value
      })
      this.runningCallbacks.add(fdef)
      try {
        const callArgs = analyzer.buildCallArgs(fdef, values, callback)
        analyzer.executeCall(fdef, callback, state, scope, { callArgs, callsiteNode: node })
      } finally {
        this.runningCallbacks.delete(fdef)
      }
    }
  }

  /**
   * NewExpression 构造器调用后触发 sink 匹配，语义对齐 triggerAtFunctionCallBefore。
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtNewExprAfter(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    const { fclos, ret } = info
    const callInfo = getOrBuildCallInfo(info)
    // the source rules NewExprArgTaintSource: an object that a constructor of this name makes from a tainted argument
    const constructors = this.checkerRuleConfigContent.sources?.NewExprArgTaintSource
    if (
      constructors?.some((rule: any) => Rules.matchField(node.callee, rule.fsig.split('.'), rule.fsig.split('.').length - 1)) &&
      info.callInfo?.callArgs?.args?.some((a: any) => a.value?.taint?.isTaintedRec)
    )
      IntroduceTaint.markTaintSource(ret, { path: node, kind: TAINT_TAG_NAME_JS_TAINT })
    this.checkSinkAtFunctionCall(node, fclos, callInfo, state)
    this.checkByFieldMatch(node, fclos, callInfo, scope, state)
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionDefinition(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (config.analyzer !== 'JavaScriptAnalyzer') {
      return
    }
    commonUtil.fillSourceScope(info.fclos, this.sourceScope)
  }

  /**
   *
   * @param node
   * @param fclos
   * @param callInfo
   * @param state
   */
  checkSinkAtFunctionCall(node: any, fclos: any, callInfo: CallInfo | undefined, state?: any) {
    const rules = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink
    if (_.isEmpty(rules)) {
      return
    }

    let rule = matchSinkAtFuncCall(node, fclos, rules, callInfo)
    rule = rule.length > 0 ? rule[0] : null
    // YASA_PROMISIFY=1: util.promisify(f) is the sink that f is
    const promisified = fclos?.getMisc?.('promisified')
    if (!rule && promisified) rule = rules.find((r: any) => r.fsig === promisified) ?? null
    const compiled = !rule && process.env.YASA_COMPILED_NAMES === '1' && compiledName(node.callee)
    if (compiled) rule = rules.find((r: any) => r.fsig && moduleVariable(r.fsig) === compiled) ?? null

    if (rule) {
      const args = Rules.prepareArgs(callInfo, fclos, rule)
      const sanitizers = SanitizerChecker.findSanitizerByIds(rule.sanitizerIds)
      const ndResultWithMatchedSanitizerTagsArray = SanitizerChecker.findTagAndMatchedSanitizer(
        node,
        fclos,
        args,
        null,
        TAINT_TAG_NAME_JS_TAINT,
        true,
        sanitizers
      )
      if (ndResultWithMatchedSanitizerTagsArray) {
        for (const ndResultWithMatchedSanitizerTags of ndResultWithMatchedSanitizerTagsArray) {
          const { nd } = ndResultWithMatchedSanitizerTags
          const { matchedSanitizerTags } = ndResultWithMatchedSanitizerTags
          let ruleName = rule.fsig
          if (typeof rule.attribute !== 'undefined') {
            const attrStr = Array.isArray(rule.attribute) ? rule.attribute.join(',') : rule.attribute
            ruleName += `\nSINK Attribute: ${attrStr}`
          }
          const taintFlowFinding = this.buildTaintFinding(
            this.getCheckerId(),
            this.desc,
            node,
            nd,
            fclos,
            TAINT_TAG_NAME_JS_TAINT,
            ruleName,
            matchedSanitizerTags,
            state?.callstack,
            state?.callsites
          )
          if (!TaintOutputStrategy.isNewFinding(this.resultManager, taintFlowFinding)) continue
          this.resultManager.newFinding(taintFlowFinding, TaintOutputStrategy.outputStrategyId)
        }
      }
    }
  }

  /**
   *
   * @param node
   * @param fclos
   * @param callInfo
   * @param scope
   * @param state
   */
  checkByFieldMatch(node: any, fclos: any, callInfo: CallInfo | undefined, scope: any, state?: any) {
    const rules = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink
    if (_.isEmpty(rules)) {
      return
    }

    let matched = false
    rules.some((rule: any) => {
      if (typeof rule.fsig !== 'string') {
        return false
      }
      const paths = rule.fsig.split('.')
      const lastIndex = rule.fsig.lastIndexOf('.')
      let RuleObj = rule.fsig.substring(0, lastIndex)
      if (lastIndex === -1) {
        RuleObj = rule.fsig
      }
      const ruleCallName = paths[paths.length - 1]
      let callName
      const { callee } = node
      if (!callee) return false
      if (callee.type === 'MemberAccess') {
        callName = callee.property.name
      } else {
        // Identifier
        callName = callee.name
      }
      const CallFull = this.getObj(fclos)
      if (typeof CallFull === 'undefined') {
        return false
      }
      const lastIndexofCall = CallFull.lastIndexOf('.')
      if (ruleCallName !== '*' && ruleCallName !== callName) {
        if (lastIndexofCall >= 0) {
          // 补偿获取一次callName
          callName = CallFull.substring(lastIndexofCall + 1)
          if (ruleCallName !== callName && rule.fsig.includes('.')) {
            return false
          }
        }
      }

      let CallObj = CallFull
      if (lastIndexofCall >= 0) {
        CallObj = CallFull.substring(0, lastIndexofCall)
      }
      if (CallObj !== RuleObj) {
        const result = QidUnifyUtil.removeParenthesesFromString(CallObj)
        if (result !== RuleObj) {
          if (!result.endsWith(`.${RuleObj}`) && !result.startsWith(`${RuleObj}.`)) {
            return false
          }
        }
      }

      const create = true

      IntroduceTaint.matchAndMark(
        paths,
        scope,
        rule,
        () => {
          matched = true
        },
        create
      )
      if (matched) {
        const args = Rules.prepareArgs(callInfo, fclos, rule)
        const sanitizers = SanitizerChecker.findSanitizerByIds(rule.sanitizerIds)
        const ndResultWithMatchedSanitizerTagsArray = SanitizerChecker.findTagAndMatchedSanitizer(
          node,
          fclos,
          args,
          scope,
          TAINT_TAG_NAME_JS_TAINT,
          true,
          sanitizers
        )
        if (ndResultWithMatchedSanitizerTagsArray) {
          for (const ndResultWithMatchedSanitizerTags of ndResultWithMatchedSanitizerTagsArray) {
            const { nd } = ndResultWithMatchedSanitizerTags
            const { matchedSanitizerTags } = ndResultWithMatchedSanitizerTags
            let ruleName = rule.fsig
            if (typeof rule.attribute !== 'undefined') {
              const attrStr = Array.isArray(rule.attribute) ? rule.attribute.join(',') : rule.attribute
              ruleName += `\n` + `SINK Attribute: ${attrStr}`
            }
            const taintFlowFinding = this.buildTaintFinding(
              this.getCheckerId(),
              this.desc,
              node,
              nd,
              fclos,
              TAINT_TAG_NAME_JS_TAINT,
              ruleName,
              matchedSanitizerTags,
              state?.callstack,
              state?.callsites
            )

            if (!TaintOutputStrategy.isNewFinding(this.resultManager, taintFlowFinding)) continue
            this.resultManager.newFinding(taintFlowFinding, TaintOutputStrategy.outputStrategyId)
          }
        }
      }
      matched = false
    })
  }

  /**
   *
   * @param fclos
   */
  getObj(fclos: any): any {
    if (typeof fclos?.qid === 'undefined' && typeof fclos?._this === 'undefined') {
      return QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(fclos.sid)
    }
    if (typeof fclos?.qid !== 'undefined') {
      let qid = fclos?.qid
      if (fclos.ast?.node?.loc?.sourcefile && fclos.ast?.node?.loc?.sourcefile.startsWith(config.maindirPrefix)) {
        const prefix = fclos.ast.node.loc.sourcefile.substring(config.maindirPrefix.length)
        const lastDotIndex = prefix.lastIndexOf('.')
        const result = lastDotIndex >= 0 ? prefix.substring(0, lastDotIndex) : prefix
        if (result) {
          qid = qid?.substring(prefix.length + 1)
        }
      }
      return QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(qid)
    }
    if (!(fclos === fclos?._this)) {
      return this.getObj(fclos._this)
    }
    return QidUnifyUtil.qidUnifyByRemoveAngleAndPrefix(fclos.sid)
  }
}

module.exports = JsTaintChecker
