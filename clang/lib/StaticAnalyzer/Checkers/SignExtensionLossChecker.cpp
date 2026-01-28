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
//   uint_small → uint_large → signed/float  (DANGEROUS)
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

#include "clang/AST/ParentMap.h"
#include "clang/StaticAnalyzer/Checkers/BuiltinCheckerRegistration.h"
#include "clang/StaticAnalyzer/Core/BugReporter/BugType.h"
#include "clang/StaticAnalyzer/Core/Checker.h"
#include "clang/StaticAnalyzer/Core/CheckerManager.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/CallEvent.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/CheckerContext.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/ProgramState.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/SymbolManager.h"

using namespace clang;
using namespace ento;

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
};

} // end anonymous namespace

// Register the state with ProgramState
// Map 1: SymbolRef → WidenedValueState (Tracks values in registers/expressions)
REGISTER_MAP_WITH_PROGRAMSTATE(WidenedValues, SymbolRef, WidenedValueState)
// Map 2: const MemRegion * → WidenedValueState (Tracks values in memory i.e.
// variables)
REGISTER_MAP_WITH_PROGRAMSTATE(WidenedRegions, const MemRegion *,
                               WidenedValueState)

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
  // Only check integral casts and integral-to-floating
  CastKind CK = Cast->getCastKind();
  if (CK != CK_IntegralCast && CK != CK_IntegralToFloating)
    return;

  detectSignExtensionLoss(Cast, C);
}

// checkBind - Track assignments to memory (variables, array elements, etc.)
void SignExtensionLossChecker::checkBind(SVal Loc, SVal Val, const Stmt *S,
                                         CheckerContext &C) const {
  const MemRegion *TargetRegion = Loc.getAsRegion();
  if (!TargetRegion)
    return;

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

  // 1. Try Symbol
  if (SymbolRef Sym = Val.getAsSymbol()) {
    WVS = State->get<WidenedValues>(Sym);
  }

  // 2. If no symbol state, inspect AST
  // checkBind doesn't always provide the specific expression, but 'S' is the
  // statement.
  if (!WVS && S) {
    const Expr *SourceExpr = nullptr;

    if (const auto *BO = dyn_cast<BinaryOperator>(S)) {
      if (BO->isAssignmentOp()) {
        SourceExpr = BO->getRHS();
      }
    } else if (const auto *DS = dyn_cast<DeclStmt>(S)) {
      if (const auto *VR = TargetRegion->getAs<VarRegion>()) {
        const VarDecl *VD = VR->getDecl();
        // Ensure this specific VarDecl is part of the DeclStmt
        if (VD && VD->hasInit() &&
            std::find(DS->decl_begin(), DS->decl_end(), VD) != DS->decl_end()) {
          SourceExpr = VD->getInit();
        }
      }
    }

    if (SourceExpr) {
      SourceExpr = SourceExpr->IgnoreParens();

      // Case A: Widening Cast Detection
      // Traverse down the cast chain to find an IntegralCast
      const Expr *CurrentE = SourceExpr;
      while (const auto *CE = dyn_cast<CastExpr>(CurrentE)) {
        if (CE->getCastKind() == CK_IntegralCast) {
          QualType SrcT = CE->getSubExpr()->getType().getCanonicalType();
          QualType DstT = CE->getType().getCanonicalType();
          ASTContext &Ctx = C.getASTContext();

          if (isUnsignedIntegerType(SrcT) && isUnsignedIntegerType(DstT) &&
              isWideningConversion(SrcT, DstT, Ctx)) {
            // Found a widening cast!
            TempWVS = WidenedValueState::getWidened(SrcT, CE->getExprLoc());
            WVS = &TempWVS;
            break; // Found it, stop looking
          }
        }

        // Continue peeling
        CurrentE = CE->getSubExpr()->IgnoreParens();
      }

      // Case B: Propagation from another Region (e.g., c = b)
      if (!WVS) {
        // Unwrap Casts (including LValueToRValue) to find the base LValue
        const Expr *Inner = SourceExpr;
        while (const auto *CE = dyn_cast<CastExpr>(Inner)) {
          Inner = CE->getSubExpr()->IgnoreParens();
        }

        if (const auto *DR = dyn_cast<DeclRefExpr>(Inner)) {
          SVal SourceLVal = C.getSVal(DR); // Get location of variable
          if (const MemRegion *SrcReg = SourceLVal.getAsRegion()) {
            WVS = State->get<WidenedRegions>(SrcReg);
          }
        } else if (const auto *LValExpr = dyn_cast<Expr>(Inner)) {
          // Try general expression (e.g. array access)
          // Use SVal to get region
          SVal SourceLVal = C.getSVal(LValExpr);
          if (const MemRegion *SrcReg = SourceLVal.getAsRegion()) {
            WVS = State->get<WidenedRegions>(SrcReg);
          }
        }
      }
    }
  }

  if (WVS) {
    // Value is widened, propagate to the region
    State = State->set<WidenedRegions>(TargetRegion, *WVS);
  } else {
    // Value is not known to be widened. Overwrite with clean state.
    if (State->contains<WidenedRegions>(TargetRegion)) {
      State = State->remove<WidenedRegions>(TargetRegion);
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
      State = State->remove<WidenedRegions>(Region);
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

  // Only track: unsigned → unsigned widening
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

  QualType DestType = Cast->getType().getCanonicalType();

  // We're only interested in conversions to signed or float types
  if (!isSignedOrFloatType(DestType))
    return;

  // Get the source expression and its type
  const Expr *SourceExpr = Cast->getSubExpr()->IgnoreParenImpCasts();
  QualType SourceType = SourceExpr->getType().getCanonicalType();

  // Source must be unsigned integer
  if (!isUnsignedIntegerType(SourceType))
    return;

  ProgramStateRef State = C.getState();
  const WidenedValueState *WVS = nullptr;

  // 1. Try to find state attached to the value's Symbol
  SVal SourceVal = C.getSVal(SourceExpr);
  SymbolRef SourceSym = SourceVal.getAsSymbol();
  if (SourceSym) {
    WVS = State->get<WidenedValues>(SourceSym);
  }

  // 2. If no symbol state, try to find state through the Region (Variable)
  //    This handles cases like 'uint32_t b = ...; int32_t c = b;' where 'b'
  //    might not have a symbol but tracks the region.
  if (!WVS) {
    if (const auto *DR = dyn_cast<DeclRefExpr>(SourceExpr)) {
      if (const auto *VD = dyn_cast<VarDecl>(DR->getDecl())) {
        const LocationContext *LCtx = C.getLocationContext();
        Loc VarLoc = C.getStoreManager().getLValueVar(VD, LCtx);
        if (const MemRegion *Region = VarLoc.getAsRegion()) {
          WVS = State->get<WidenedRegions>(Region);
        }
      }
    } else if (const auto *LValue = dyn_cast<Expr>(SourceExpr)) {
      // General LValue case (e.g. array element)
      // SourceExpr is already stripped of ImplicitCasts (including
      // LValueToRValue), so we can directly evaluate it to get the Region
      // (LValue).
      SVal LocVal = C.getSVal(SourceExpr);
      if (const MemRegion *Region = LocVal.getAsRegion()) {
        WVS = State->get<WidenedRegions>(Region);
      }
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

//===----------------------------------------------------------------------===//
// Checker Registration
//===----------------------------------------------------------------------===//

void ento::registerSignExtensionLossChecker(CheckerManager &mgr) {
  mgr.registerChecker<SignExtensionLossChecker>();
}

bool ento::shouldRegisterSignExtensionLossChecker(const CheckerManager &mgr) {
  return true;
}
