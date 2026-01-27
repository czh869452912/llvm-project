//===--- StrictConversionCheck.cpp - clang-tidy ---------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "StrictConversionCheck.h"
#include "clang/AST/ASTContext.h"
#include "clang/ASTMatchers/ASTMatchFinder.h"
#include "clang/AST/Type.h"

using namespace clang::ast_matchers;

namespace clang::tidy::embedded {

// Helper function: Recursively unwrap arrays/structs to find base variable
// Examples:
//   g_ui32_test_data[1][1]           → g_ui32_test_data
//   g_st_test_buf[i].ui16_test       → g_st_test_buf
//   array[i].struct_member.field     → array
static const VarDecl *getReferencedVar(const Expr *E) {
  while (E) {
    E = E->IgnoreParenImpCasts();

    // Direct variable reference
    if (const auto *DRE = dyn_cast<DeclRefExpr>(E)) {
      return dyn_cast<VarDecl>(DRE->getDecl());
    }

    // Array subscript: array[index] → recurse on 'array'
    if (const auto *ASE = dyn_cast<ArraySubscriptExpr>(E)) {
      E = ASE->getBase();
      continue;
    }

    // Struct member: struct.member → recurse on 'struct'
    if (const auto *ME = dyn_cast<MemberExpr>(E)) {
      E = ME->getBase();
      continue;
    }

    // Pointer dereference: stop here (inter-procedural analysis required)
    if (const auto *UO = dyn_cast<UnaryOperator>(E)) {
      if (UO->getOpcode() == UO_Deref) {
        break;  // Cannot track through pointers
      }
    }

    break;
  }
  return nullptr;
}

StrictConversionCheck::StrictConversionCheck(StringRef Name, ClangTidyContext *Context)
    : ClangTidyCheck(Name, Context),
      CheckWidthMismatch(Options.get("CheckWidthMismatch", true)),
      CheckSignednessMismatch(Options.get("CheckSignednessMismatch", true)),
      AllowWideningConversions(Options.get("AllowWideningConversions", false)),
      IgnoreIntegerLiterals(Options.get("IgnoreIntegerLiterals", true)),
      IgnoreBooleanConversions(Options.get("IgnoreBooleanConversions", true)),
      CheckFloatingPointConversions(Options.get("CheckFloatingPointConversions", false)),
      CheckSignExtensionLoss(Options.get("CheckSignExtensionLoss", true)) {}

void StrictConversionCheck::storeOptions(ClangTidyOptions::OptionMap &Opts) {
  Options.store(Opts, "CheckWidthMismatch", CheckWidthMismatch);
  Options.store(Opts, "CheckSignednessMismatch", CheckSignednessMismatch);
  Options.store(Opts, "AllowWideningConversions", AllowWideningConversions);
  Options.store(Opts, "IgnoreIntegerLiterals", IgnoreIntegerLiterals);
  Options.store(Opts, "IgnoreBooleanConversions", IgnoreBooleanConversions);
  Options.store(Opts, "CheckFloatingPointConversions", CheckFloatingPointConversions);
  Options.store(Opts, "CheckSignExtensionLoss", CheckSignExtensionLoss);
}

void StrictConversionCheck::registerMatchers(MatchFinder *Finder) {
  // Match integer conversions
  Finder->addMatcher(
      implicitCastExpr(
          hasCastKind(CK_IntegralCast),
          unless(isExpansionInSystemHeader())
      ).bind("implicitCast"),
      this
  );

  // Match floating point conversions (if enabled)
  Finder->addMatcher(
      implicitCastExpr(
          anyOf(
              hasCastKind(CK_FloatingToIntegral),
              hasCastKind(CK_IntegralToFloating),
              hasCastKind(CK_FloatingCast)
          ),
          unless(isExpansionInSystemHeader())
      ).bind("floatingCast"),
      this
  );

  // Match sign extension loss patterns (if enabled)
  if (CheckSignExtensionLoss) {
    // Matcher 1: Initialization-time detection
    // Detects: uint32_t c = (uint32_t) a; ... int32_t d = c;
    Finder->addMatcher(
        castExpr(
            // Final cast (will verify dest type in handler)
            anyOf(
                hasCastKind(CK_IntegralCast),
                hasCastKind(CK_IntegralToFloating)
            ),

            // Source is a variable reference
            hasSourceExpression(
                ignoringParenImpCasts(
                    declRefExpr(
                        to(
                            varDecl(
                                // Backtrack: variable was initialized from cast
                                hasInitializer(
                                    ignoringParenImpCasts(
                                        castExpr(
                                            hasCastKind(CK_IntegralCast),
                                            hasSourceExpression(
                                                ignoringParenImpCasts(
                                                    declRefExpr(
                                                        to(
                                                            varDecl().bind("origin_var_init")
                                                        )
                                                    )
                                                )
                                            )
                                        ).bind("widening_cast_init")
                                    )
                                )
                            ).bind("intermediate_var_init")
                        )
                    )
                )
            ),
            unless(isExpansionInSystemHeader())
        ).bind("final_cast_init"),
        this
    );

    // Matcher 2: Match final conversions from variables/arrays/structs
    // (will check WideningAssignments map for assignment-time detection)
    Finder->addMatcher(
        castExpr(
            anyOf(
                hasCastKind(CK_IntegralCast),
                hasCastKind(CK_IntegralToFloating)
            ),
            // Source expression (any type: variable, array element, struct member)
            hasSourceExpression(
                ignoringParenImpCasts(
                    expr().bind("final_cast_source_expr")
                )
            ),
            unless(isExpansionInSystemHeader())
        ).bind("final_cast_assign"),
        this
    );

    // Matcher 3: Track widening assignments (arrays/structs/variables)
    // Detects: array[i] = (wider_type) source; or struct.member = (wider_type) source;
    Finder->addMatcher(
        binaryOperator(
            hasOperatorName("="),

            // LHS: Any expression (array element, struct member, variable)
            hasLHS(expr().bind("assigned_lhs")),

            // RHS: Cast expression
            hasRHS(
                ignoringParenImpCasts(
                    castExpr(
                        hasCastKind(CK_IntegralCast),
                        // Source expression (any type)
                        hasSourceExpression(expr().bind("widening_source_expr"))
                    ).bind("widening_assign")
                )
            ),

            unless(isExpansionInSystemHeader())
        ).bind("assignment_op"),
        this
    );
  }
}

void StrictConversionCheck::check(const MatchFinder::MatchResult &Result) {
  ASTContext &Context = *Result.Context;

  // Check for widening assignments (populate tracking map)
  const auto *AssignmentOp = Result.Nodes.getNodeAs<BinaryOperator>("assignment_op");
  if (AssignmentOp && CheckSignExtensionLoss) {
    checkWideningAssignment(Result);
    return;
  }

  // Check for sign extension loss (initialization-time pattern)
  const auto *FinalCastInit = Result.Nodes.getNodeAs<CastExpr>("final_cast_init");
  if (FinalCastInit && CheckSignExtensionLoss) {
    checkSignExtensionLoss(Result);
    return;
  }

  // Check for sign extension loss (assignment-time pattern)
  const auto *FinalCastAssign = Result.Nodes.getNodeAs<CastExpr>("final_cast_assign");
  if (FinalCastAssign && CheckSignExtensionLoss) {
    // Extract base variable from the cast source expression
    const Expr *SourceExpr = Result.Nodes.getNodeAs<Expr>("final_cast_source_expr");
    if (SourceExpr) {
      const VarDecl *BaseVar = getReferencedVar(SourceExpr);
      // Check if this base variable (array/struct/var) was widened via assignment
      if (BaseVar && WideningAssignments.count(BaseVar) > 0) {
        checkSignExtensionLoss(Result);
      }
    }
    return;
  }

  // Check for floating point casts
  const auto *FloatingCast = Result.Nodes.getNodeAs<ImplicitCastExpr>("floatingCast");
  if (FloatingCast) {
    if (!CheckFloatingPointConversions)
      return;
    checkFloatingPointConversion(FloatingCast, Context);
    return;
  }

  // Check for integer casts
  const auto *CastExpr = Result.Nodes.getNodeAs<ImplicitCastExpr>("implicitCast");
  if (!CastExpr) return;

  // Get source and destination types
  QualType SourceType = CastExpr->getSubExpr()->getType().getCanonicalType();
  QualType DestType = CastExpr->getType().getCanonicalType();

  if (!SourceType->isIntegerType() || !DestType->isIntegerType())
    return;

  // Filter: Ignore boolean conversions if configured
  if (IgnoreBooleanConversions &&
      (SourceType->isBooleanType() || DestType->isBooleanType()))
    return;

  // Filter: Ignore integer literals if configured
  if (IgnoreIntegerLiterals) {
    const Expr *SubExpr = CastExpr->getSubExpr()->IgnoreParenImpCasts();
    if (isa<IntegerLiteral>(SubExpr)) {
      // Check if the literal value fits in the destination type
      Expr::EvalResult EvalResult;
      if (SubExpr->EvaluateAsInt(EvalResult, Context)) {
        llvm::APSInt Value = EvalResult.Val.getInt();
        uint64_t DestWidth = Context.getTypeSize(DestType);
        bool DestSigned = DestType->isSignedIntegerType();

        // Check if value fits without truncation
        bool ValueFits = false;
        if (DestSigned) {
          int64_t MaxVal = (1LL << (DestWidth - 1)) - 1;
          int64_t MinVal = -(1LL << (DestWidth - 1));
          ValueFits = (Value >= MinVal && Value <= MaxVal);
        } else {
          uint64_t MaxVal = (DestWidth >= 64) ? UINT64_MAX : ((1ULL << DestWidth) - 1);
          ValueFits = (Value >= 0 && (uint64_t)Value.getExtValue() <= MaxVal);
        }

        if (ValueFits)
          return;  // Literal fits, don't warn
      }
    }
  }

  // Analyze type properties
  uint64_t SourceWidth = Context.getTypeSize(SourceType);
  uint64_t DestWidth = Context.getTypeSize(DestType);
  bool SourceSigned = SourceType->isSignedIntegerType();
  bool DestSigned = DestType->isSignedIntegerType();

  // Detection logic
  bool IsWidthMismatch = (SourceWidth != DestWidth);
  bool IsSignednessMismatch = (SourceSigned != DestSigned);

  if (!IsWidthMismatch && !IsSignednessMismatch)
    return;

  // Apply configuration filters
  if (IsWidthMismatch && !CheckWidthMismatch)
    return;
  if (IsSignednessMismatch && !CheckSignednessMismatch)
    return;
  if (AllowWideningConversions && IsWidthMismatch &&
      SourceWidth < DestWidth && !IsSignednessMismatch)
    return;

  // Build diagnostic message
  std::string DiagMsg;
  if (IsWidthMismatch && IsSignednessMismatch) {
    DiagMsg = std::string("implicit conversion changes both bit width (") +
              std::to_string(SourceWidth) + " to " + std::to_string(DestWidth) +
              ") and signedness (" + (SourceSigned ? "signed" : "unsigned") +
              " to " + (DestSigned ? "signed" : "unsigned") + ")";
  } else if (IsWidthMismatch) {
    DiagMsg = std::string("implicit conversion changes bit width from ") +
              std::to_string(SourceWidth) + " to " + std::to_string(DestWidth);
  } else {
    DiagMsg = std::string("implicit conversion changes signedness (") +
              (SourceSigned ? "signed" : "unsigned") + " to " +
              (DestSigned ? "signed" : "unsigned") + ")";
  }

  // Emit diagnostic with fix-it hint
  auto Diag = diag(CastExpr->getExprLoc(), DiagMsg);

  // Suggest explicit cast as a fix
  std::string CastText = "(" + DestType.getAsString() + ")";
  Diag << FixItHint::CreateInsertion(CastExpr->getSubExpr()->getBeginLoc(), CastText);
}

void StrictConversionCheck::checkFloatingPointConversion(
    const ImplicitCastExpr *CastExpr, ASTContext &Context) {
  QualType SourceType = CastExpr->getSubExpr()->getType().getCanonicalType();
  QualType DestType = CastExpr->getType().getCanonicalType();

  std::string DiagMsg;
  CastKind Kind = CastExpr->getCastKind();

  if (Kind == CK_FloatingToIntegral) {
    // Float -> Integer: Risk of truncation and undefined behavior
    DiagMsg = std::string("implicit conversion from floating point (") +
              SourceType.getAsString() + ") to integer (" +
              DestType.getAsString() +
              ") may cause truncation and undefined behavior in embedded systems";
  } else if (Kind == CK_IntegralToFloating) {
    // Integer -> Float: Risk of precision loss
    uint64_t IntWidth = Context.getTypeSize(SourceType);
    DiagMsg = std::string("implicit conversion from integer (") +
              SourceType.getAsString() + ", " + std::to_string(IntWidth) +
              " bits) to floating point (" + DestType.getAsString() +
              ") may lose precision";
  } else if (Kind == CK_FloatingCast) {
    // Float -> Float: Check if narrowing (double -> float)
    uint64_t SourceWidth = Context.getTypeSize(SourceType);
    uint64_t DestWidth = Context.getTypeSize(DestType);
    if (SourceWidth > DestWidth) {
      DiagMsg = std::string("implicit narrowing conversion from ") +
                SourceType.getAsString() + " to " + DestType.getAsString() +
                " may lose precision";
    } else {
      // Widening float conversion (float -> double) is generally safe
      return;
    }
  }

  // Emit diagnostic with fix-it hint
  auto Diag = diag(CastExpr->getExprLoc(), DiagMsg);

  // Suggest explicit cast as a fix
  std::string CastText = "(" + DestType.getAsString() + ")";
  Diag << FixItHint::CreateInsertion(CastExpr->getSubExpr()->getBeginLoc(), CastText);
}

void StrictConversionCheck::checkWideningAssignment(
    const MatchFinder::MatchResult &Result) {
  ASTContext &Context = *Result.Context;

  const Expr *LHS = Result.Nodes.getNodeAs<Expr>("assigned_lhs");
  const Expr *SourceExpr = Result.Nodes.getNodeAs<Expr>("widening_source_expr");
  const auto *WideningCast = Result.Nodes.getNodeAs<CastExpr>("widening_assign");

  if (!LHS || !SourceExpr || !WideningCast)
    return;

  // Extract base variable from LHS (handles arrays/structs)
  // Example: g_ui32_test_data[1][1] → g_ui32_test_data
  const VarDecl *AssignedVar = getReferencedVar(LHS);
  if (!AssignedVar)
    return;

  // Get types (use LHS expression type, not variable declaration type)
  // For array[i], this gives element type (uint32_t), not array type (uint32_t[10])
  QualType AssignedType = LHS->getType().getCanonicalType();
  QualType OriginType = SourceExpr->getType().getCanonicalType();

  // Only track unsigned → unsigned widening
  if (!AssignedType->isUnsignedIntegerType() ||
      !OriginType->isUnsignedIntegerType())
    return;

  uint64_t AssignedWidth = Context.getTypeSize(AssignedType);
  uint64_t OriginWidth = Context.getTypeSize(OriginType);

  // Check if this is a widening assignment
  if (AssignedWidth > OriginWidth) {
    // Store: Base variable → {Original source type, Location}
    // NOTE: This is conservative - tracks entire array/struct
    WideningAssignments[AssignedVar] =
        std::make_pair(OriginType, WideningCast->getBeginLoc());
  }
}

void StrictConversionCheck::checkSignExtensionLoss(
    const MatchFinder::MatchResult &Result) {
  ASTContext &Context = *Result.Context;

  // Try to extract nodes for initialization-time pattern
  const auto *FinalCastInit = Result.Nodes.getNodeAs<CastExpr>("final_cast_init");
  const auto *IntermediateVarInit = Result.Nodes.getNodeAs<VarDecl>("intermediate_var_init");
  const auto *WideningCastInit = Result.Nodes.getNodeAs<CastExpr>("widening_cast_init");
  const auto *OriginVarInit = Result.Nodes.getNodeAs<VarDecl>("origin_var_init");

  // Try to extract nodes for assignment-time pattern
  const auto *FinalCastAssign = Result.Nodes.getNodeAs<CastExpr>("final_cast_assign");
  const Expr *FinalCastSourceExpr = Result.Nodes.getNodeAs<Expr>("final_cast_source_expr");

  const CastExpr *FinalCast = nullptr;
  const VarDecl *IntermediateVar = nullptr;
  const VarDecl *OriginVar = nullptr;
  QualType IntermediateType;
  QualType OriginType;
  SourceLocation WideningLoc;
  bool IsAssignmentPattern = false;

  // Determine which pattern matched
  if (FinalCastInit && IntermediateVarInit && WideningCastInit && OriginVarInit) {
    // Initialization-time pattern
    FinalCast = FinalCastInit;
    IntermediateVar = IntermediateVarInit;
    OriginVar = OriginVarInit;
    IntermediateType = IntermediateVar->getType().getCanonicalType();
    OriginType = OriginVar->getType().getCanonicalType();
    WideningLoc = WideningCastInit->getBeginLoc();
    IsAssignmentPattern = false;
  } else if (FinalCastAssign && FinalCastSourceExpr) {
    // Assignment-time pattern - extract base variable and check map
    const VarDecl *BaseVar = getReferencedVar(FinalCastSourceExpr);
    if (BaseVar) {
      auto It = WideningAssignments.find(BaseVar);
      if (It != WideningAssignments.end()) {
        FinalCast = FinalCastAssign;
        IntermediateVar = BaseVar;
        // For assignment pattern: get types from expression and map
        IntermediateType = FinalCastSourceExpr->getType().getCanonicalType();
        OriginType = It->second.first;  // QualType stored in map
        WideningLoc = It->second.second;
        IsAssignmentPattern = true;
        OriginVar = nullptr;  // May not have origin var for array/struct cases
      } else {
        return; // Not found in map
      }
    } else {
      return; // Could not extract base variable
    }
  } else {
    return; // Neither pattern matched
  }

  if (!FinalCast || !IntermediateVar)
    return;

  // Get final destination type
  QualType FinalDestType = FinalCast->getType().getCanonicalType();

  // Verify types match the dangerous pattern
  // Only warn if: origin and intermediate are unsigned, and final is signed or float
  if (!OriginType->isUnsignedIntegerType() ||
      !IntermediateType->isUnsignedIntegerType())
    return;

  // Final destination must be signed integer or floating point
  if (!FinalDestType->isSignedIntegerType() && !FinalDestType->isFloatingType())
    return;

  // Get bit widths
  uint64_t IntermediateWidth = Context.getTypeSize(IntermediateType);
  uint64_t OriginWidth = Context.getTypeSize(OriginType);

  // Only warn if intermediate is WIDER than origin (true widening)
  if (IntermediateWidth <= OriginWidth)
    return;

  // Build comprehensive diagnostic message
  std::string SignedOriginType = "int" + std::to_string(OriginWidth) + "_t";
  std::string DiagMsg;

  if (OriginVar) {
    // Initialization pattern: we have the origin variable
    DiagMsg =
        std::string("suspected sign extension loss: variable '") +
        IntermediateVar->getNameAsString() + "' (" +
        IntermediateType.getAsString() + ", " +
        std::to_string(IntermediateWidth) + "-bit) was widened from smaller " +
        "unsigned type (" + OriginType.getAsString() + " '" +
        OriginVar->getNameAsString() + "', " +
        std::to_string(OriginWidth) + "-bit), then converted to " +
        FinalDestType.getAsString() + "; " +
        "if '" + OriginVar->getNameAsString() +
        "' may contain signed values, cast to signed type first (e.g., " +
        SignedOriginType + " temp = (" + SignedOriginType + ")" +
        OriginVar->getNameAsString() + ")";
  } else {
    // Assignment pattern: we only have the type
    DiagMsg =
        std::string("suspected sign extension loss: variable/array '") +
        IntermediateVar->getNameAsString() + "' (" +
        IntermediateType.getAsString() + ", " +
        std::to_string(IntermediateWidth) + "-bit) was widened from smaller " +
        "unsigned type (" + OriginType.getAsString() + ", " +
        std::to_string(OriginWidth) + "-bit), then converted to " +
        FinalDestType.getAsString() + "; " +
        "if source may contain signed values, cast to signed type first (e.g., " +
        SignedOriginType + ")";
  }

  // Emit single comprehensive warning at final cast location
  diag(FinalCast->getExprLoc(), DiagMsg);
}

} // namespace clang::tidy::embedded
