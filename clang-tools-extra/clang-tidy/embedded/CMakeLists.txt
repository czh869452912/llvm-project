set(LLVM_LINK_COMPONENTS
  support
  )

add_clang_library(clangTidyEmbeddedModule
  EmbeddedTidyModule.cpp
  StrictConversionCheck.cpp

  LINK_LIBS
  clangTidy
  clangTidyUtils

  DEPENDS
  ClangDriverOptions
  )

clang_target_link_libraries(clangTidyEmbeddedModule
  PRIVATE
  clangAST
  clangASTMatchers
  clangBasic
  clangLex
  clangTooling
  )
