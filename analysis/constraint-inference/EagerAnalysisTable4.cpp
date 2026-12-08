// Path-sensitive constraints exported by Clang's symbolic execution engine.
#include "clang/AST/Decl.h"
#include "clang/AST/Expr.h"
#include "clang/AST/Stmt.h"
#include "clang/StaticAnalyzer/Core/Checker.h"
#include "clang/StaticAnalyzer/Core/BugReporter/BugReporter.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/ExplodedGraph.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/ExprEngine.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/CheckerContext.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/MemRegion.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/ProgramStateTrait.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/SymbolManager.h"
#include "clang/StaticAnalyzer/Frontend/CheckerRegistry.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/raw_ostream.h"
#include <cstdlib>
#include <set>
#include <string>

using namespace clang;
using namespace ento;

struct Predicate {
  SymbolRef expression;
  bool truth;
  bool operator==(const Predicate &other) const {
    return expression == other.expression && truth == other.truth;
  }
  void Profile(llvm::FoldingSetNodeID &id) const {
    id.AddPointer(expression);
    id.AddBoolean(truth);
  }
};
REGISTER_LIST_WITH_PROGRAMSTATE(EagerPredicates, Predicate)

namespace {
using Object = llvm::json::Object;
using Array = llvm::json::Array;
using Value = llvm::json::Value;

std::string symbolText(SymbolRef symbol) {
  std::string text;
  llvm::raw_string_ostream stream(text);
  symbol->dumpToStream(stream);
  return text;
}

const ParmVarDecl *inputParameter(const Stmt *statement,
                                 const std::set<unsigned> &indices) {
  if (!statement) return nullptr;
  if (const auto *reference = dyn_cast<DeclRefExpr>(statement))
    if (const auto *parameter = dyn_cast<ParmVarDecl>(reference->getDecl()))
      if (indices.count(parameter->getFunctionScopeIndex())) return parameter;
  for (const Stmt *child : statement->children())
    if (const auto *parameter = inputParameter(child, indices)) return parameter;
  return nullptr;
}

std::string expressionText(const Expr *expression, ASTContext &context) {
  std::string text;
  llvm::raw_string_ostream stream(text);
  expression->printPretty(stream, nullptr, PrintingPolicy(context.getLangOpts()));
  stream.flush();
  return text;
}

bool bitField(const Expr *expression, ASTContext &context,
              uint64_t &shift, uint64_t &mask) {
  expression = expression->IgnoreParenImpCasts();
  const auto *andExpr = dyn_cast<BinaryOperator>(expression);
  if (!andExpr || andExpr->getOpcode() != BO_And) return false;
  const auto *right = andExpr->getRHS()->IgnoreParenImpCasts();
  Expr::EvalResult maskValue;
  if (!right->EvaluateAsInt(maskValue, context)) return false;
  const auto *shiftExpr = dyn_cast<BinaryOperator>(andExpr->getLHS()->IgnoreParenImpCasts());
  if (!shiftExpr || shiftExpr->getOpcode() != BO_Shr) return false;
  Expr::EvalResult shiftValue;
  if (!shiftExpr->getRHS()->EvaluateAsInt(shiftValue, context)) return false;
  shift = shiftValue.Val.getInt().getLimitedValue();
  mask = maskValue.Val.getInt().getLimitedValue();
  return true;
}

Object typeInfo(QualType type, ASTContext &context) {
  return Object{{"bits", static_cast<int64_t>(context.getTypeSize(type))},
          {"signed", type->isSignedIntegerOrEnumerationType()}};
}

Object constant(const llvm::APSInt &integer) {
  llvm::SmallString<32> digits;
  integer.toString(digits, 10);
  return Object{{"kind", "constant"}, {"value", digits.str().str()},
          {"bits", integer.getBitWidth()}, {"signed", integer.isSigned()}};
}

Object expression(SymbolRef symbol, ASTContext &context) {
  Object result = typeInfo(symbol->getType(), context);
  if (const auto *value = dyn_cast<SymbolRegionValue>(symbol)) {
    if (const auto *region = dyn_cast<VarRegion>(value->getRegion())) {
      if (const auto *parameter = dyn_cast<ParmVarDecl>(region->getDecl())) {
        result["kind"] = "argument";
        result["index"] = parameter->getFunctionScopeIndex();
        result["name"] = parameter->getNameAsString();
        return result;
      }
    }
  }
  if (const auto *cast = dyn_cast<SymbolCast>(symbol)) {
    result["kind"] = "cast";
    result["operand"] = expression(cast->getOperand(), context);
    return result;
  }
  if (const auto *unary = dyn_cast<UnarySymExpr>(symbol)) {
    result["kind"] = "unary";
    result["operator"] = UnaryOperator::getOpcodeStr(unary->getOpcode()).str();
    result["operand"] = expression(unary->getOperand(), context);
    return result;
  }
  if (const auto *binary = dyn_cast<BinarySymExpr>(symbol)) {
    result["kind"] = "binary";
    result["operator"] = BinaryOperator::getOpcodeStr(binary->getOpcode()).str();
    if (const auto *node = dyn_cast<SymIntExpr>(symbol)) {
      result["left"] = expression(node->getLHS(), context);
      result["right"] = constant(node->getRHS());
    } else if (const auto *node = dyn_cast<IntSymExpr>(symbol)) {
      result["left"] = constant(node->getLHS());
      result["right"] = expression(node->getRHS(), context);
    } else if (const auto *node = dyn_cast<SymSymExpr>(symbol)) {
      result["left"] = expression(node->getLHS(), context);
      result["right"] = expression(node->getRHS(), context);
    }
    return result;
  }
  result["kind"] = "opaque";
  result["text"] = symbolText(symbol);
  return result;
}

Value value(SVal sval, ASTContext &context) {
  if (auto integer = sval.getAs<nonloc::ConcreteInt>())
    return constant(integer->getValue());
  if (SymbolRef symbol = sval.getAsSymbol())
    return expression(symbol, context);
  return Object{{"kind", "unsupported"}, {"text", "unknown return value"}};
}

class EagerAnalysis : public Checker<eval::Assume, check::BeginFunction,
                                      check::EndFunction, check::EndAnalysis,
                                      check::LiveSymbols> {
  bool selected(CheckerContext &context) const {
    const auto *function = dyn_cast<FunctionDecl>(context.getLocationContext()->getDecl());
    const char *entry = std::getenv("EAGER_ENTRY");
    return context.inTopFrame() && function && entry && function->getNameAsString() == entry;
  }

public:
  void collectSwitches(const FunctionDecl *function, const Stmt *statement,
                       const std::set<unsigned> &commandParameters,
                       unsigned inputIndex,
                       bool commandGuarded,
                       std::set<std::pair<const FunctionDecl *, unsigned>> &visited,
                       ASTContext &context) const {
    if (!statement) return;
    bool guarded = commandGuarded;
    if (const auto *branch = dyn_cast<IfStmt>(statement))
      guarded |= inputParameter(branch->getCond(), commandParameters) != nullptr;
    if (const auto *switchStatement = dyn_cast<SwitchStmt>(statement))
      guarded |= inputParameter(switchStatement->getCond(), commandParameters) != nullptr;
    if (const auto *binary = dyn_cast<BinaryOperator>(statement)) {
      if (binary->getOpcode() == BO_EQ || binary->getOpcode() == BO_NE) {
        const Expr *sides[] = {binary->getLHS(), binary->getRHS()};
        for (unsigned inputSide = 0; inputSide < 2; ++inputSide) {
          const auto *parameter = inputParameter(sides[inputSide], commandParameters);
          if (!parameter || !commandParameters.count(parameter->getFunctionScopeIndex()))
            continue;
          Expr::EvalResult evaluated;
          if (!sides[1 - inputSide]->EvaluateAsInt(evaluated, context))
            continue;
          Object event{{"kind", "comparison"}, {"entry", function->getNameAsString()},
                       {"function", function->getNameAsString()},
                       {"parameter_name", parameter->getNameAsString()},
                       {"parameter", inputIndex},
                       {"case_parameter", parameter->getFunctionScopeIndex()},
                       {"expression", expressionText(sides[inputSide], context)},
                       {"operator", BinaryOperator::getOpcodeStr(binary->getOpcode()).str()},
                       {"value", constant(evaluated.Val.getInt())}};
          uint64_t shift, mask;
          if (bitField(sides[inputSide], context, shift, mask)) {
            event["field_shift"] = static_cast<int64_t>(shift);
            event["field_mask"] = static_cast<int64_t>(mask);
          }
          llvm::outs() << "EAGER_JSON " << Value(std::move(event)) << '\n';
          break;
        }
      }
    }
    if (const auto *switchStatement = dyn_cast<SwitchStmt>(statement)) {
      const auto *parameter = inputParameter(switchStatement->getCond(), commandParameters);
      if (parameter && parameter->getType()->isIntegerType() &&
          commandParameters.count(parameter->getFunctionScopeIndex())) {
        Array cases;
        for (const SwitchCase *item = switchStatement->getSwitchCaseList(); item;
             item = item->getNextSwitchCase()) {
          const auto *caseStatement = dyn_cast<CaseStmt>(item);
          if (!caseStatement) continue;
          Expr::EvalResult evaluated;
          if (caseStatement->getLHS()->EvaluateAsInt(evaluated, context))
            cases.push_back(constant(evaluated.Val.getInt()));
        }
        Object event{{"kind", "switch"}, {"entry", function->getNameAsString()},
                     {"function", function->getNameAsString()},
                     {"parameter_name", parameter->getNameAsString()},
                     {"parameter", inputIndex},
                     {"case_parameter", parameter->getFunctionScopeIndex()},
                     {"expression", expressionText(switchStatement->getCond(), context)},
                     {"cases", std::move(cases)}};
        uint64_t shift, mask;
        if (bitField(switchStatement->getCond(), context, shift, mask)) {
          event["field_shift"] = static_cast<int64_t>(shift);
          event["field_mask"] = static_cast<int64_t>(mask);
        }
        llvm::outs() << "EAGER_JSON " << Value(std::move(event)) << '\n';
      }
    }
    if (!guarded) if (const auto *call = dyn_cast<CallExpr>(statement)) {
      const auto *callee = call->getDirectCallee();
      if (callee && callee->hasBody()) {
        for (unsigned i = 0; i < call->getNumArgs() && i < callee->getNumParams(); ++i) {
          const auto *argument = dyn_cast<DeclRefExpr>(
              call->getArg(i)->IgnoreParenImpCasts());
          const auto *source = argument ? dyn_cast<ParmVarDecl>(argument->getDecl()) : nullptr;
          if (source && source->getDeclContext() == function &&
              commandParameters.count(source->getFunctionScopeIndex()) &&
              visited.insert({callee, i}).second) {
            collectSwitches(callee, callee->getBody(), {i}, inputIndex, false,
                            visited, context);
          }
        }
      }
    }
    for (const Stmt *child : statement->children())
      collectSwitches(function, child, commandParameters, inputIndex, guarded,
                      visited, context);
  }

  void checkBeginFunction(CheckerContext &context) const {
    if (!selected(context)) return;
    const auto *function = cast<FunctionDecl>(context.getLocationContext()->getDecl());
    Array parameters;
    for (const auto *parameter : function->parameters()) {
      Object info = typeInfo(parameter->getType(), context.getASTContext());
      info["index"] = parameter->getFunctionScopeIndex();
      info["name"] = parameter->getNameAsString();
      info["pointer"] = parameter->getType()->isPointerType();
      parameters.push_back(std::move(info));
    }
    llvm::outs() << "EAGER_JSON " << Value(Object{{"kind", "entry"},
        {"entry", function->getNameAsString()}, {"parameters", std::move(parameters)}}) << '\n';
    const char *index = std::getenv("EAGER_INPUT_INDEX");
    const unsigned inputIndex = index ? std::strtoul(index, nullptr, 10) : 1;
    std::set<std::pair<const FunctionDecl *, unsigned>> visited;
    visited.insert({function, inputIndex});
    std::set<unsigned> commandParameters{inputIndex};
    collectSwitches(function, function->getBody(), commandParameters, inputIndex,
                    false, visited, context.getASTContext());
  }

  ProgramStateRef evalAssume(ProgramStateRef state, SVal condition, bool truth) const {
    SymbolRef symbol = condition.getAsSymbol();
    if (!symbol) return state;
    Predicate predicate{symbol, truth};
    for (const auto &previous : state->get<EagerPredicates>())
      if (previous == predicate) return state;
    return state->add<EagerPredicates>(predicate);
  }

  void checkLiveSymbols(ProgramStateRef state, SymbolReaper &reaper) const {
    for (const auto &predicate : state->get<EagerPredicates>())
      reaper.markLive(predicate.expression);
  }

  void checkEndFunction(const ReturnStmt *statement, CheckerContext &context) const {
    if (!selected(context)) return;
    const auto *function = cast<FunctionDecl>(context.getLocationContext()->getDecl());
    Array predicates;
    for (const auto &predicate : context.getState()->get<EagerPredicates>())
      predicates.push_back(Object{{"expression", expression(predicate.expression, context.getASTContext())},
                                  {"truth", predicate.truth}});
    Object path{{"kind", "path"}, {"entry", function->getNameAsString()},
                {"end_kind", statement ? "return" : "fallthrough"},
                {"predicates", std::move(predicates)}};
    if (statement && statement->getRetValue()) {
      path["return"] = value(context.getSVal(statement->getRetValue()), context.getASTContext());
      auto location = context.getSourceManager().getPresumedLoc(statement->getBeginLoc());
      if (location.isValid()) {
        path["file"] = location.getFilename();
        path["line"] = location.getLine();
      }
    }
    llvm::outs() << "EAGER_JSON " << Value(std::move(path)) << '\n';
  }

  void checkEndAnalysis(ExplodedGraph &graph, BugReporter &, ExprEngine &) const {
    const char *entry = std::getenv("EAGER_ENTRY");
    if (!entry) return;
    unsigned terminalNodes = 0;
    for (auto it = graph.eop_begin(), end = graph.eop_end(); it != end; ++it) {
      const ExplodedNode *node = *it;
      const auto *function = node ? dyn_cast<FunctionDecl>(&node->getCodeDecl())
                                  : nullptr;
      if (function && function->getNameAsString() == entry)
        ++terminalNodes;
    }
    llvm::outs() << "EAGER_JSON " << Value(Object{{"kind", "terminal_summary"},
        {"entry", entry}, {"end_of_path_nodes", terminalNodes}}) << '\n';
  }
};
} // namespace

extern "C" void clang_registerCheckers(CheckerRegistry &registry) {
  registry.addChecker<EagerAnalysis>("eager.Constraints", "Export per-path input constraints", "");
}
extern "C" const char clang_analyzerAPIVersionString[] = CLANG_ANALYZER_API_VERSION_STRING;
