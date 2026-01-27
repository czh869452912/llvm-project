//===--- StrictConversionCheck.h - clang-tidy -------------------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#ifndef LLVM_CLANG_TOOLS_EXTRA_CLANG_TIDY_EMBEDDED_STRICTCONVERSIONCHECK_H
#define LLVM_CLANG_TOOLS_EXTRA_CLANG_TIDY_EMBEDDED_STRICTCONVERSIONCHECK_H

#include "../ClangTidyCheck.h"

namespace clang::tidy::embedded {

/// Detects unsafe implicit integer type conversions in embedded C code.
///
/// Identifies conversions that change bit width, signedness, or both.
/// Configurable to allow selective checking and widening conversions.
///
/// For the user-facing documentation see:
/// http://clang.llvm.org/extra/clang-tidy/checks/embedded/strict-conversion.html
class StrictConversionCheck : public ClangTidyCheck {
public:
  StrictConversionCheck(StringRef Name, ClangTidyContext *Context);
  void registerMatchers(ast_matchers::MatchFinder *Finder) override;
  void check(const ast_matchers::MatchFinder::MatchResult &Result) override;
  void storeOptions(ClangTidyOptions::OptionMap &Opts) override;

private:
  void checkFloatingPointConversion(const ImplicitCastExpr *CastExpr,
                                     ASTContext &Context);
  void checkSignExtensionLoss(const ast_matchers::MatchFinder::MatchResult &Result);
  void checkWideningAssignment(const ast_matchers::MatchFinder::MatchResult &Result);

  const bool CheckWidthMismatch;
  const bool CheckSignednessMismatch;
  const bool AllowWideningConversions;
  const bool IgnoreIntegerLiterals;
  const bool IgnoreBooleanConversions;
  const bool CheckFloatingPointConversions;
  const bool CheckSignExtensionLoss;

  // State tracking for assignment-time widening detection
  // Tracks variables/arrays/structs that received widening assignments
  // Key: Base variable (extracted via getReferencedVar)
  // Value: {Original source type, Location of widening cast}
  std::map<const VarDecl*, std::pair<QualType, SourceLocation>> WideningAssignments;
};

} // namespace clang::tidy::embedded

#endif // LLVM_CLANG_TOOLS_EXTRA_CLANG_TIDY_EMBEDDED_STRICTCONVERSIONCHECK_H
