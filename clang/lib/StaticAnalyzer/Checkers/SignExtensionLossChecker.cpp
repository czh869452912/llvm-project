//===-- SignExtensionLossChecker.cpp ----------------------------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// This checker detects sign extension loss in type conversion chains,
// especially when an unsigned value is widened and then converted to a signed
// or floating type. This is particularly dangerous in embedded systems where
// the original value may have represented a signed quantity.
//
// Pattern detected:
//   uint_small 芒鈥?uint_large 芒鈥?signed/float  (DANGEROUS)
//
// Example:
//   uint16_t a = -1;  // 0xFFFF
//   uint32_t b = (uint32_t)a;  // 0x0000FFFF (zero-extended)
//   int32_t c = b;  // 0x0000FFFF = 65535, NOT -1 (sign bit lost)
//
// This checker uses path-sensitive analysis and supports Cross-Translation-Unit
// (CTU) analysis to detect these patterns across function and file boundaries.
//
//===----------------------------------------------------------------------===//

#include "clang/AST/ASTTypeTraits.h"
#include "clang/AST/ExprCXX.h"
#include "clang/AST/ParentMap.h"
#include "clang/AST/ParentMapContext.h"
#include "clang/Basic/SourceManager.h"
#include "clang/StaticAnalyzer/Checkers/BuiltinCheckerRegistration.h"
#include "clang/StaticAnalyzer/Core/BugReporter/BugType.h"
#include "clang/StaticAnalyzer/Core/Checker.h"
#include "clang/StaticAnalyzer/Core/CheckerManager.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/CallEvent.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/CheckerContext.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/ProgramState.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/SymbolManager.h"
#include "llvm/Support/raw_ostream.h"

using namespace clang;
using namespace ento;

#ifndef SIGNEXTLOSS_DEBUG
#define SIGNEXTLOSS_DEBUG 0
#endif

#define SIGNEXTLOSS_DEBUG_STREAM()                                             \
  for (bool _signext_debug_once = SIGNEXTLOSS_DEBUG; _signext_debug_once;       \
       _signext_debug_once = false)                                            \
  llvm::errs()


namespace {

//===----------------------------------------------------------------------===//
// WidenedValueState - Tracks state of widened values
//===----------------------------------------------------------------------===//

struct WidenedValueState {
private:
  QualType OriginalType;      // Original narrow unsigned type (e.g., uint16_t)
  SourceLocation WideningLoc; // Where widening occurred
  bool IsDefinitelyWidened;   // True if from direct assignment/initialization

  WidenedValueState(QualType Orig, SourceLocation Loc, bool IsDefinite)
      : OriginalType(Orig), WideningLoc(Loc), IsDefinitelyWidened(IsDefinite) {}

public:
  // Factory methods
  static WidenedValueState getWidened(QualType Orig, SourceLocation Loc) {
    return WidenedValueState(Orig, Loc, true);
  }

  // Accessors
  QualType getOriginalType() const { return OriginalType; }
  SourceLocation getWideningLocation() const { return WideningLoc; }
  bool isDefinitelyWidened() const { return IsDefinitelyWidened; }

  // Required for ProgramState storage
  bool operator==(const WidenedValueState &X) const {
    return OriginalType == X.OriginalType && WideningLoc == X.WideningLoc &&
           IsDefinitelyWidened == X.IsDefinitelyWidened;
  }

  void Profile(llvm::FoldingSetNodeID &ID) const {
    ID.Add(OriginalType);
    ID.AddInteger(WideningLoc.getRawEncoding());
    ID.AddBoolean(IsDefinitelyWidened);
  }
};

//===----------------------------------------------------------------------===//
// SignExtensionLossChecker
//===----------------------------------------------------------------------===//

class SignExtensionLossChecker
    : public Checker<check::PreStmt<CastExpr>, check::PostStmt<CastExpr>,
                     check::Bind, check::PreCall, check::PostCall,
                     check::DeadSymbols, check::PointerEscape> {

  // Bug type
  const BugType SignExtensionLossBugType{this, "Sign Extension Loss",
                                         "Type Conversion Error"};
  const BugType SignExtensionLossLiteralBugType{
      this, "Sign Extension Loss (Literal Operation)", "Type Conversion Error"};

public:
  // Checker callbacks
  void checkPreStmt(const CastExpr *Cast, CheckerContext &C) const;
  void checkPostStmt(const CastExpr *Cast, CheckerContext &C) const;
  void checkBind(SVal Loc, SVal Val, const Stmt *S, CheckerContext &C) const;
  void checkPreCall(const CallEvent &Call, CheckerContext &C) const;
  void checkPostCall(const CallEvent &Call, CheckerContext &C) const;
  void checkDeadSymbols(SymbolReaper &SymReaper, CheckerContext &C) const;
  ProgramStateRef checkPointerEscape(ProgramStateRef State,
                                     const InvalidatedSymbols &Escaped,
                                     const CallEvent *Call,
                                     PointerEscapeKind Kind) const;

private:
  // Helper methods
  void trackWideningCast(const CastExpr *Cast, CheckerContext &C) const;
  void detectSignExtensionLoss(const CastExpr *Cast, CheckerContext &C) const;
  void reportBug(const Expr *E, CheckerContext &C,
                 const WidenedValueState &State, QualType DestType,
                 StringRef ExtraInfo = "") const;
  void reportLiteralBug(const Expr *E, CheckerContext &C,
                        const WidenedValueState &State, QualType DestType,
                        StringRef OpKind) const;
  bool isIntegerLiteralOperation(const CastExpr *Cast, CheckerContext &C,
                                 StringRef &OpKind) const;
  bool isIntegerLiteralExpr(const Expr *E) const;
  bool containsIntegerLiteral(const Expr *E) const;
  bool containsStmt(const Stmt *Root, const Stmt *Needle) const;
  bool findWideningCastInExpr(const Expr *E, CheckerContext &C,
                              WidenedValueState &Out) const;
  const WidenedValueState *lookupWidenedState(ProgramStateRef State,
                                              const MemRegion *Region) const;
  struct ReferencedVarInfo {
    const VarDecl *VD = nullptr;
    bool IsSubscriptOrMember = false;
  };
  ReferencedVarInfo getReferencedVarInfo(const Expr *E) const;

  // Type checking helpers
  bool isUnsignedIntegerType(QualType T) const {
    return T->isUnsignedIntegerType();
  }

  bool isSignedOrFloatType(QualType T) const {
    return T->isSignedIntegerType() || T->isFloatingType();
  }

  bool isWideningConversion(QualType From, QualType To, ASTContext &Ctx) const {
    return Ctx.getTypeSize(To) > Ctx.getTypeSize(From);
  }

  // Expression unwrapping helper
  const Expr *ignoreWrappers(const Expr *E) const {
    if (!E)
      return nullptr;

    const Expr *Current = E;
    const Expr *Last = nullptr;
    while (Current != Last) {
      Last = Current;
      Current = Current->IgnoreParenImpCasts();
      if (const auto *EWC = dyn_cast<ExprWithCleanups>(Current)) {
        Current = EWC->getSubExpr();
      } else if (const auto *C = dyn_cast<ConstantExpr>(Current)) {
        Current = C->getSubExpr();
      } else if (const auto *GSE = dyn_cast<GenericSelectionExpr>(Current)) {
        if (GSE->isResultDependent())
          break;
        Current = GSE->getResultExpr();
      }
    }
    return Current;
  }

  // Wrapper stripper that preserves implicit casts (needed for implicit
  // widening detection).
  const Expr *ignoreWrappersKeepCasts(const Expr *E) const {
    if (!E)
      return nullptr;

    const Expr *Current = E;
    const Expr *Last = nullptr;
    while (Current != Last) {
      Last = Current;
      Current = Current->IgnoreParens();
      if (const auto *EWC = dyn_cast<ExprWithCleanups>(Current)) {
        Current = EWC->getSubExpr();
      } else if (const auto *C = dyn_cast<ConstantExpr>(Current)) {
        Current = C->getSubExpr();
      } else if (const auto *GSE = dyn_cast<GenericSelectionExpr>(Current)) {
        if (GSE->isResultDependent())
          break;
        Current = GSE->getResultExpr();
      }
    }
    return Current;
  }
};

} // end anonymous namespace

// Register the state with ProgramState
// Map 1: SymbolRef 芒鈥?WidenedValueState (Tracks values in registers/expressions)
REGISTER_MAP_WITH_PROGRAMSTATE(WidenedValues, SymbolRef, WidenedValueState)
// Map 2: const MemRegion * 芒鈥?WidenedValueState (Tracks values in memory i.e.
// variables)
REGISTER_MAP_WITH_PROGRAMSTATE(WidenedRegions, const MemRegion *,
                               WidenedValueState)
// Map 3: const VarDecl * -> WidenedValueState (Tracks if a base var has *any*
// widened element/member)
REGISTER_MAP_WITH_PROGRAMSTATE(WidenedBaseVars, const VarDecl *,
                               WidenedValueState)
// Map 4: const VarDecl * -> WidenedValueState (Tracks exact variable widening)
REGISTER_MAP_WITH_PROGRAMSTATE(WidenedVars, const VarDecl *, WidenedValueState)

//===----------------------------------------------------------------------===//
// Callback Implementations
//===----------------------------------------------------------------------===//

// checkPostStmt<CastExpr> - Track widening casts
void SignExtensionLossChecker::checkPostStmt(const CastExpr *Cast,
                                             CheckerContext &C) const {
  // Only track integral casts
  if (Cast->getCastKind() != CK_IntegralCast)
    return;

  trackWideningCast(Cast, C);
}

// checkPreStmt<CastExpr> - Detect sign extension loss
void SignExtensionLossChecker::checkPreStmt(const CastExpr *Cast,
                                            CheckerContext &C) const {
  {
    const SourceManager &SM = C.getSourceManager();
    unsigned Line = SM.getSpellingLineNumber(Cast->getExprLoc());
    unsigned Col = SM.getSpellingColumnNumber(Cast->getExprLoc());
    SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] checkPreStmt @"
                 << Line << ":" << Col << " kind="
                 << Cast->getCastKindName() << "\n";
  }
  // Only check integral casts and integral-to-floating
  CastKind CK = Cast->getCastKind();
  if (CK != CK_IntegralCast && CK != CK_IntegralToFloating)
    return;

  detectSignExtensionLoss(Cast, C);
}

// checkBind - Track assignments to memory (variables, array elements, etc.)
void SignExtensionLossChecker::checkBind(SVal Loc, SVal Val, const Stmt *S,
                                         CheckerContext &C) const {
  SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] checkBind enter\n";
  const MemRegion *TargetRegion = Loc.getAsRegion();
  if (!TargetRegion) {
    SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] checkBind: no TargetRegion\n";
    return;
  }

  // We are storing 'Val' into 'Region'.
  // If 'Val' is significantly widened, we should mark 'Region' as holding a
  // widened value. We check 3 sources of info:
  // 1. Symbol of Val (if symbolic)
  // 2. Direct Widening Cast in AST (if concrete/constant)
  // 3. Propagation from another Region (if concrete/constant copy)

  ProgramStateRef State = C.getState();
  const WidenedValueState *WVS = nullptr;
  WidenedValueState TempWVS = WidenedValueState::getWidened(
      QualType(), SourceLocation()); // Placeholder
  const Expr *TargetExpr = nullptr;
  const Expr *SourceExpr = nullptr;

  // 1. Try Symbol
  if (SymbolRef Sym = Val.getAsSymbol()) {
    WVS = State->get<WidenedValues>(Sym);
    if (WVS)
      SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] checkBind: WVS from symbol\n";
  }

  // 2. Inspect AST to find source/target expressions
  // checkBind doesn't always provide the specific expression, but 'S' is the
  // statement.
  if (S) {
    const SourceManager &SM = C.getSourceManager();
    unsigned StmtLine = SM.getSpellingLineNumber(S->getBeginLoc());
    unsigned StmtCol = SM.getSpellingColumnNumber(S->getBeginLoc());
    if (const auto *BO = dyn_cast<BinaryOperator>(S)) {
      if (BO->isAssignmentOp()) {
        TargetExpr = BO->getLHS();
        SourceExpr = BO->getRHS();
        SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] checkBind: assignment @"
                     << StmtLine << ":" << StmtCol << "\n";
      }
    } else if (const auto *DS = dyn_cast<DeclStmt>(S)) {
      if (const auto *VR = TargetRegion->getAs<VarRegion>()) {
        const VarDecl *VD = VR->getDecl();
        // Ensure this specific VarDecl is part of the DeclStmt
        if (VD && VD->hasInit() &&
            std::find(DS->decl_begin(), DS->decl_end(), VD) != DS->decl_end()) {
          SourceExpr = VD->getInit();
          SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] checkBind: decl init @"
                       << StmtLine << ":" << StmtCol << "\n";
        }
      }
    }
  }

  // 3. If no symbol state, inspect AST to infer widening
  if (!WVS && SourceExpr) {
    // Case A: Widening Cast Detection (explicit or implicit)
    if (findWideningCastInExpr(SourceExpr, C, TempWVS)) {
      WVS = &TempWVS;
      SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] checkBind: widening cast in expr\n";
    }

    // Case B: Propagation from another Region (e.g., c = b)
    if (!WVS) {
      // Unwrap Casts (including LValueToRValue) to find the base LValue
      const Expr *Inner = ignoreWrappers(SourceExpr);
      while (const auto *CE = dyn_cast<CastExpr>(Inner)) {
        Inner = ignoreWrappers(CE->getSubExpr());
      }

      if (const auto *DR = dyn_cast<DeclRefExpr>(Inner)) {
        SVal SourceLVal = C.getSVal(DR); // Get location of variable
        if (const MemRegion *SrcReg = SourceLVal.getAsRegion()) {
          WVS = lookupWidenedState(State, SrcReg);
          if (WVS)
            SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] checkBind: WVS from SrcReg\n";
        }
      } else if (const auto *LValExpr = dyn_cast<Expr>(Inner)) {
        // Try general expression (e.g. array access)
        // Use SVal to get region
        SVal SourceLVal = C.getSVal(LValExpr);
        if (const MemRegion *SrcReg = SourceLVal.getAsRegion()) {
          WVS = lookupWidenedState(State, SrcReg);
          if (WVS)
            SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] checkBind: WVS from LValExpr\n";
        }
      }
    }
  }

  if (WVS) {
    SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] checkBind: store WVS to TargetRegion\n";
    // Value is widened, propagate to the region
    State = State->set<WidenedRegions>(TargetRegion, *WVS);

    // If we are writing through a subscript/member, also tag the base var
    // conservatively.
    ReferencedVarInfo LHSInfo;
    if (TargetExpr) {
      LHSInfo = getReferencedVarInfo(TargetExpr);
    } else if (const auto *VR = TargetRegion->getAs<VarRegion>()) {
      LHSInfo.VD = VR->getDecl();
      LHSInfo.IsSubscriptOrMember = false;
    }

    if (LHSInfo.VD) {
      if (LHSInfo.IsSubscriptOrMember) {
        State = State->set<WidenedBaseVars>(LHSInfo.VD, *WVS);
        SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] checkBind: set WidenedBaseVars\n";
      } else {
        State = State->set<WidenedVars>(LHSInfo.VD, *WVS);
        SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] checkBind: set WidenedVars\n";
      }
      SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] checkBind: LHS base var = "
                   << LHSInfo.VD->getName() << "\n";
    }

  } else {
    // Value is not known to be widened. Overwrite with clean state.
    if (State->contains<WidenedRegions>(TargetRegion)) {
      State = State->remove<WidenedRegions>(TargetRegion);
    }
    if (const auto *VR = TargetRegion->getAs<VarRegion>()) {
      const VarDecl *VD = VR->getDecl();
      if (VD && State->contains<WidenedVars>(VD)) {
        State = State->remove<WidenedVars>(VD);
        SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] checkBind: remove WidenedVars\n";
      }
    }
  }

  C.addTransition(State);
}

// checkPreCall - Check function arguments for sign extension loss
void SignExtensionLossChecker::checkPreCall(const CallEvent &Call,
                                            CheckerContext &C) const {
  // For each argument, check if it's a widened value being converted
  for (unsigned i = 0; i < Call.getNumArgs(); ++i) {
    const Expr *Arg = Call.getArgExpr(i);
    if (!Arg)
      continue;

    // Check if there's an implicit cast in the argument
    if (const auto *Cast = dyn_cast<ImplicitCastExpr>(Arg->IgnoreParens())) {
      CastKind CK = Cast->getCastKind();
      if (CK == CK_IntegralCast || CK == CK_IntegralToFloating) {
        detectSignExtensionLoss(Cast, C);
      }
    }
  }
}

// checkPostCall - Track return values that may be widened
void SignExtensionLossChecker::checkPostCall(const CallEvent &Call,
                                             CheckerContext &C) const {
  // Get the return value symbol
  SVal RetVal = Call.getReturnValue();
  SymbolRef RetSym = RetVal.getAsSymbol();
  if (!RetSym)
    return;

  // Check if the return type is an unsigned integer
  QualType RetType = Call.getResultType().getCanonicalType();
  if (!isUnsignedIntegerType(RetType))
    return;

  // For CTU analysis: if the function is inlined or analyzed,
  // the widened state should already be propagated through symbolic execution.
  // No additional tracking needed here for basic CTU support.
}

// checkDeadSymbols - Clean up state for dead symbols
void SignExtensionLossChecker::checkDeadSymbols(SymbolReaper &SymReaper,
                                                CheckerContext &C) const {
  ProgramStateRef State = C.getState();

  // Clean up WidenedValues (Symbols)
  auto MapValues = State->get<WidenedValues>();
  for (auto [Sym, WVS] : MapValues) {
    if (SymReaper.isDead(Sym)) {
      State = State->remove<WidenedValues>(Sym);
    }
  }

  // Clean up WidenedRegions (Regions)
  auto MapRegions = State->get<WidenedRegions>();
  for (auto [Region, WVS] : MapRegions) {
    if (!SymReaper.isLiveRegion(Region)) {
      // PROTECT GLOBALS:
      // Don't remove state for globals just because they don't appear in
      // the current stack frame analysis. They persist.
      const MemSpaceRegion *MS = Region->getMemorySpace();
      bool IsGlobal =
          isa<GlobalsSpaceRegion>(MS) || isa<StackArgumentsSpaceRegion>(MS);

      if (!IsGlobal) {
        if (const auto *VR = dyn_cast<VarRegion>(Region)) {
          if (VR->getDecl()->hasGlobalStorage())
            IsGlobal = true;
        }
      }

      if (!IsGlobal) {
        State = State->remove<WidenedRegions>(Region);
      }
    }
  }

  // Clean up WidenedVars / WidenedBaseVars (VarDecls)
  const LocationContext *LCtx = SymReaper.getLocationContext();
  if (LCtx) {
    auto VarMap = State->get<WidenedVars>();
    for (auto [VD, WVS] : VarMap) {
      if (!VD || VD->hasGlobalStorage())
        continue;
      Loc VarLoc = C.getStoreManager().getLValueVar(VD, LCtx);
      if (const MemRegion *Region = VarLoc.getAsRegion()) {
        if (!SymReaper.isLiveRegion(Region)) {
          State = State->remove<WidenedVars>(VD);
        }
      }
    }

    auto BaseMap = State->get<WidenedBaseVars>();
    for (auto [VD, WVS] : BaseMap) {
      if (!VD || VD->hasGlobalStorage())
        continue;
      Loc VarLoc = C.getStoreManager().getLValueVar(VD, LCtx);
      if (const MemRegion *Region = VarLoc.getAsRegion()) {
        if (!SymReaper.isLiveRegion(Region)) {
          State = State->remove<WidenedBaseVars>(VD);
        }
      }
    }
  }

  if (State != C.getState()) {
    C.addTransition(State);
  }
}

// checkPointerEscape - Handle escaping pointers
ProgramStateRef SignExtensionLossChecker::checkPointerEscape(
    ProgramStateRef State, const InvalidatedSymbols &Escaped,
    const CallEvent *Call, PointerEscapeKind Kind) const {

  // Remove escaped symbols from tracking
  for (SymbolRef Sym : Escaped) {
    State = State->remove<WidenedValues>(Sym);
  }

  // Note: We don't necessarily need to invalidate regions here solely on
  // pointer escape unless we believe the external function modifies them. The
  // Checkers generic invalidation mechanism handles region content
  // invalidation. If a region is invalidated, CheckBind is NOT called, but the
  // value inside changes. Ideally, we should listen to region invalidation
  // events, but checkPointerEscape covers symbols. For safety, users might want
  // to invalidate reachable regions, but let's stick to symbols for now as the
  // primary value carrier.

  return State;
}

//===----------------------------------------------------------------------===//
// Helper Method Implementations
//===----------------------------------------------------------------------===//

void SignExtensionLossChecker::trackWideningCast(const CastExpr *Cast,
                                                 CheckerContext &C) const {
  QualType SourceType = Cast->getSubExpr()->getType().getCanonicalType();
  QualType DestType = Cast->getType().getCanonicalType();
  ASTContext &Ctx = C.getASTContext();

  // Only track: unsigned 芒鈥?unsigned widening
  if (!isUnsignedIntegerType(SourceType) || !isUnsignedIntegerType(DestType))
    return;

  if (!isWideningConversion(SourceType, DestType, Ctx))
    return;

  // Get the symbol for the cast result
  SVal CastVal = C.getSVal(Cast);
  SymbolRef CastSym = CastVal.getAsSymbol();
  if (!CastSym)
    return;

  // Record this as a widened value
  ProgramStateRef State = C.getState();
  WidenedValueState WVS =
      WidenedValueState::getWidened(SourceType, Cast->getExprLoc());
  State = State->set<WidenedValues>(CastSym, WVS);
  C.addTransition(State);
}

void SignExtensionLossChecker::detectSignExtensionLoss(
    const CastExpr *Cast, CheckerContext &C) const {
  const SourceManager &SM = C.getSourceManager();
  unsigned Line = SM.getSpellingLineNumber(Cast->getExprLoc());
  unsigned Col = SM.getSpellingColumnNumber(Cast->getExprLoc());
  SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] detect enter @"
               << Line << ":" << Col << " kind="
               << Cast->getCastKindName() << "\n";

  QualType DestType = Cast->getType().getCanonicalType();

  // We're only interested in conversions to signed or float types
  if (!isSignedOrFloatType(DestType)) {
    SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] detect: dest type not signed/float\n";
    return;
  }

  // Get the source expression and its type
  const Expr *SourceExpr = Cast->getSubExpr()->IgnoreParenImpCasts();
  QualType SourceType = SourceExpr->getType().getCanonicalType();

  // Source must be unsigned integer
  if (!isUnsignedIntegerType(SourceType)) {
    SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] detect: source not unsigned ("
                 << SourceType.getAsString() << ")\n";
    return;
  }

  SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] detect: src=" << SourceType.getAsString()
               << " dst=" << DestType.getAsString() << "\n";

  ProgramStateRef State = C.getState();
  const WidenedValueState *WVS = nullptr;

  // 1. Try to find state attached to the value's Symbol
  SVal SourceVal = C.getSVal(SourceExpr);
  SymbolRef SourceSym = SourceVal.getAsSymbol();
  if (SourceSym) {
    WVS = State->get<WidenedValues>(SourceSym);
    if (WVS)
      SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] detect: WVS from symbol\n";
  }

  // 2. If no symbol state, try to find state through the Region (Variable)
  //    This handles cases like 'uint32_t b = ...; int32_t c = b;' where 'b'
  //    might not have a symbol but tracks the region.
  if (!WVS) {
    const MemRegion *Region = SourceVal.getAsRegion();
    if (!Region) {
      if (const auto *DR = dyn_cast<DeclRefExpr>(SourceExpr)) {
        if (const auto *VD = dyn_cast<VarDecl>(DR->getDecl())) {
          const LocationContext *LCtx = C.getLocationContext();
          Loc VarLoc = C.getStoreManager().getLValueVar(VD, LCtx);
          Region = VarLoc.getAsRegion();
        }
      }
    }

    if (Region) {
      WVS = lookupWidenedState(State, Region);
      if (WVS)
        SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] detect: WVS from region\n";

      // If we couldn't find a region-based state, try looking up the stored
      // value's symbol.
      if (!WVS) {
        if (auto LocVal = SourceVal.getAs<Loc>()) {
          SVal StoredVal = State->getSVal(*LocVal, SourceType);
          if (SymbolRef StoredSym = StoredVal.getAsSymbol()) {
            WVS = State->get<WidenedValues>(StoredSym);
            if (WVS)
              SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] detect: WVS from stored symbol\n";
          }
        }
      }
    }
  }

  if (!WVS) {
    ReferencedVarInfo Info = getReferencedVarInfo(SourceExpr);
    if (Info.VD) {
      if (const WidenedValueState *VarWVS = State->get<WidenedVars>(Info.VD)) {
        WVS = VarWVS;
        SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] detect: WVS from WidenedVars\n";
      } else if (Info.IsSubscriptOrMember) {
        WVS = State->get<WidenedBaseVars>(Info.VD);
        if (WVS)
          SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] detect: WVS from WidenedBaseVars\n";
      }
      SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] detect: base var = "
                   << Info.VD->getName() << " sub/member="
                   << (Info.IsSubscriptOrMember ? "Y" : "N") << "\n";
    } else {
      SIGNEXTLOSS_DEBUG_STREAM() << "[SignExtLoss] detect: base var not found\n";
    }
  }

  if (!WVS)
    return;

  // Verify this is truly a widening scenario
  ASTContext &Ctx = C.getASTContext();
  uint64_t OriginalWidth = Ctx.getTypeSize(WVS->getOriginalType());
  uint64_t IntermediateWidth = Ctx.getTypeSize(SourceType);

  if (IntermediateWidth <= OriginalWidth)
    return;

  StringRef OpKind;
  if (isIntegerLiteralOperation(Cast, C, OpKind)) {
    reportLiteralBug(Cast, C, *WVS, DestType, OpKind);
    return;
  }

  // Report the bug!
  reportBug(Cast, C, *WVS, DestType);
}

void SignExtensionLossChecker::reportBug(const Expr *E, CheckerContext &C,
                                         const WidenedValueState &State,
                                         QualType DestType,
                                         StringRef ExtraInfo) const {

  // Generate error node
  ExplodedNode *ErrNode = C.generateNonFatalErrorNode();
  if (!ErrNode)
    return;

  // Build diagnostic message
  QualType OrigType = State.getOriginalType();
  ASTContext &Ctx = C.getASTContext();
  uint64_t OrigWidth = Ctx.getTypeSize(OrigType);

  SmallString<256> Msg;
  llvm::raw_svector_ostream OS(Msg);

  OS << "suspected sign extension loss: value was widened from "
     << OrigType.getAsString() << " (" << OrigWidth << "-bit) "
     << "to unsigned type, then converted to " << DestType.getAsString() << "; "
     << "if the original value may represent signed data, "
     << "cast to signed type first (e.g., int" << OrigWidth << "_t)";

  if (!ExtraInfo.empty()) {
    OS << "; " << ExtraInfo;
  }

  // Create bug report
  auto Report = std::make_unique<PathSensitiveBugReport>(
      SignExtensionLossBugType, OS.str(), ErrNode);
  Report->addRange(E->getSourceRange());

  C.emitReport(std::move(Report));
}

void SignExtensionLossChecker::reportLiteralBug(
    const Expr *E, CheckerContext &C, const WidenedValueState &State,
    QualType DestType, StringRef OpKind) const {
  ExplodedNode *ErrNode = C.generateNonFatalErrorNode();
  if (!ErrNode)
    return;

  QualType OrigType = State.getOriginalType();
  ASTContext &Ctx = C.getASTContext();
  uint64_t OrigWidth = Ctx.getTypeSize(OrigType);

  SmallString<256> Msg;
  llvm::raw_svector_ostream OS(Msg);

  OS << "suspected sign extension loss in " << OpKind
     << ": value was widened from " << OrigType.getAsString() << " ("
     << OrigWidth << "-bit) to unsigned type, then converted to "
     << DestType.getAsString() << "; if the original value may represent "
     << "signed data, cast to signed type first (e.g., int" << OrigWidth
     << "_t)";

  auto Report = std::make_unique<PathSensitiveBugReport>(
      SignExtensionLossLiteralBugType, OS.str(), ErrNode);
  Report->addRange(E->getSourceRange());

  C.emitReport(std::move(Report));
}

bool SignExtensionLossChecker::isIntegerLiteralExpr(const Expr *E) const {
  const Expr *Cur = ignoreWrappers(E);
  if (!Cur)
    return false;

  while (Cur) {
    Cur = Cur->IgnoreParenImpCasts();
    if (const auto *CE = dyn_cast<CastExpr>(Cur)) {
      Cur = ignoreWrappers(CE->getSubExpr());
      continue;
    }
    if (const auto *UO = dyn_cast<UnaryOperator>(Cur)) {
      UnaryOperatorKind Op = UO->getOpcode();
      if (Op == UO_Plus || Op == UO_Minus || Op == UO_Not || Op == UO_LNot) {
        Cur = ignoreWrappers(UO->getSubExpr());
        continue;
      }
    }
    break;
  }

  return isa<IntegerLiteral>(Cur) || isa<CharacterLiteral>(Cur) ||
         isa<CXXBoolLiteralExpr>(Cur);
}

bool SignExtensionLossChecker::containsIntegerLiteral(const Expr *E) const {
  if (!E)
    return false;

  if (isIntegerLiteralExpr(E))
    return true;

  const Expr *Cur = ignoreWrappers(E);
  if (!Cur)
    return false;

  for (const Stmt *Child : Cur->children()) {
    const auto *ChildExpr = dyn_cast_or_null<Expr>(Child);
    if (ChildExpr && containsIntegerLiteral(ChildExpr))
      return true;
  }

  return false;
}

bool SignExtensionLossChecker::containsStmt(const Stmt *Root,
                                            const Stmt *Needle) const {
  if (!Root || !Needle)
    return false;
  if (Root == Needle)
    return true;
  for (const Stmt *Child : Root->children()) {
    if (containsStmt(Child, Needle))
      return true;
  }
  return false;
}

bool SignExtensionLossChecker::isIntegerLiteralOperation(
    const CastExpr *Cast, CheckerContext &C, StringRef &OpKind) const {
  ASTContext &Ctx = C.getASTContext();
  DynTypedNode Node = DynTypedNode::create(*Cast);

  for (unsigned Depth = 0; Depth < 10; ++Depth) {
    auto Parents = Ctx.getParents(Node);
    if (Parents.empty())
      break;

    const DynTypedNode &Parent = Parents[0];

    if (const auto *CAO = Parent.get<CompoundAssignOperator>()) {
      if (containsIntegerLiteral(CAO->getRHS())) {
        OpKind = "compound assignment with integer literal";
        return true;
      }
      Node = Parent;
      continue;
    }

    if (const auto *BO = Parent.get<BinaryOperator>()) {
      if (BO->isAssignmentOp()) {
        Node = Parent;
        continue;
      }

      const Expr *LHS = BO->getLHS();
      const Expr *RHS = BO->getRHS();
      const Expr *Sibling = nullptr;

      if (containsStmt(LHS, Cast))
        Sibling = RHS;
      else if (containsStmt(RHS, Cast))
        Sibling = LHS;

      bool HasLiteral = false;
      if (Sibling)
        HasLiteral = containsIntegerLiteral(Sibling);
      else
        HasLiteral = containsIntegerLiteral(LHS) ||
                     containsIntegerLiteral(RHS);

      if (HasLiteral) {
        if (BO->isComparisonOp())
          OpKind = "comparison with integer literal";
        else if (BO->isShiftOp())
          OpKind = "shift with integer literal";
        else if (BO->isAdditiveOp() || BO->isMultiplicativeOp())
          OpKind = "arithmetic with integer literal";
        else if (BO->isBitwiseOp())
          OpKind = "bitwise op with integer literal";
        else if (BO->isLogicalOp())
          OpKind = "logical op with integer literal";
        else
          OpKind = "binary op with integer literal";
        return true;
      }

      Node = Parent;
      continue;
    }

    if (const auto *UO = Parent.get<UnaryOperator>()) {
      if (UO->isIncrementDecrementOp()) {
        OpKind = "increment/decrement";
        return true;
      }
      Node = Parent;
      continue;
    }

    if (Parent.get<ParenExpr>() || Parent.get<ImplicitCastExpr>() ||
        Parent.get<ExprWithCleanups>() ||
        Parent.get<MaterializeTemporaryExpr>() ||
        Parent.get<CXXBindTemporaryExpr>() || Parent.get<CStyleCastExpr>()) {
      Node = Parent;
      continue;
    }

    if (Parent.get<Expr>()) {
      Node = Parent;
      continue;
    }

    break;
  }

  return false;
}

bool SignExtensionLossChecker::findWideningCastInExpr(
    const Expr *E, CheckerContext &C, WidenedValueState &Out) const {
  const Expr *Current = ignoreWrappersKeepCasts(E);
  ASTContext &Ctx = C.getASTContext();

  while (Current) {
    if (const auto *CE = dyn_cast<CastExpr>(Current)) {
      if (CE->getCastKind() == CK_IntegralCast) {
        QualType SrcT = CE->getSubExpr()->getType().getCanonicalType();
        QualType DstT = CE->getType().getCanonicalType();

        if (isUnsignedIntegerType(SrcT) && isUnsignedIntegerType(DstT) &&
            isWideningConversion(SrcT, DstT, Ctx)) {
          Out = WidenedValueState::getWidened(SrcT, CE->getExprLoc());
          return true;
        }
      }

      Current = ignoreWrappersKeepCasts(CE->getSubExpr());
      continue;
    }

    break;
  }

  return false;
}

const WidenedValueState *SignExtensionLossChecker::lookupWidenedState(
    ProgramStateRef State, const MemRegion *Region) const {
  if (!Region)
    return nullptr;

  if (const WidenedValueState *WVS = State->get<WidenedRegions>(Region))
    return WVS;
  if (const auto *VR = Region->getBaseRegion()->getAs<VarRegion>()) {
    const VarDecl *VD = VR->getDecl();
    if (const WidenedValueState *WVS = State->get<WidenedVars>(VD))
      return WVS;
    if (const WidenedValueState *WVS = State->get<WidenedBaseVars>(VD))
      return WVS;
  }
  return nullptr;
}

SignExtensionLossChecker::ReferencedVarInfo
SignExtensionLossChecker::getReferencedVarInfo(const Expr *E) const {
  ReferencedVarInfo Info;
  const Expr *Cur = E;
  while (Cur) {
    Cur = Cur->IgnoreParenImpCasts();

    if (const auto *DRE = dyn_cast<DeclRefExpr>(Cur)) {
      Info.VD = dyn_cast<VarDecl>(DRE->getDecl());
      return Info;
    }

    if (const auto *ASE = dyn_cast<ArraySubscriptExpr>(Cur)) {
      Info.IsSubscriptOrMember = true;
      Cur = ASE->getBase();
      continue;
    }

    if (const auto *ME = dyn_cast<MemberExpr>(Cur)) {
      Info.IsSubscriptOrMember = true;
      Cur = ME->getBase();
      continue;
    }

    if (const auto *UO = dyn_cast<UnaryOperator>(Cur)) {
      if (UO->getOpcode() == UO_Deref)
        break;
      Cur = UO->getSubExpr();
      continue;
    }

    break;
  }

  return Info;
}

//===----------------------------------------------------------------------===//
// Checker Registration
//===----------------------------------------------------------------------===//

void ento::registerSignExtensionLossChecker(CheckerManager &mgr) {
  mgr.registerChecker<SignExtensionLossChecker>();
}

bool ento::shouldRegisterSignExtensionLossChecker(const CheckerManager &mgr) {
  return true;
}
