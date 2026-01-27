//===--- EmbeddedTidyModule.cpp - clang-tidy -----------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "../ClangTidy.h"
#include "../ClangTidyModule.h"
#include "../ClangTidyModuleRegistry.h"
#include "StrictConversionCheck.h"

namespace clang::tidy {
namespace embedded {

class EmbeddedModule : public ClangTidyModule {
public:
  void addCheckFactories(ClangTidyCheckFactories &CheckFactories) override {
    // Checks will be registered here by add_new_check.py
    CheckFactories.registerCheck<StrictConversionCheck>(
        "embedded-strict-conversion");
  }
};

} // namespace embedded

// Register the EmbeddedTidyModule using this statically initialized variable.
static ClangTidyModuleRegistry::Add<embedded::EmbeddedModule>
    X("embedded-module", "Adds embedded systems lint checks.");

// This anchor is used to force the linker to link in the generated object file
// and thus register the EmbeddedModule.
volatile int EmbeddedModuleAnchorSource = 0;

} // namespace clang::tidy
