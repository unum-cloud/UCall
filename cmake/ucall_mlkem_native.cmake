# The pin for mlkem-native, compiled unmodified into one object library per ML-KEM-768 rung, so it brings no CMake
# project of its own: only `mlkem/` is compiled, and the proofs, tests and scripts beside it stay unbuilt.
# Its native backends are GNU assembly, which MSVC does not parse, so MSVC builds take its C alone.
include(FetchContent)
FetchContent_Declare(
    mlkem_native
    GIT_REPOSITORY https://github.com/pq-code-package/mlkem-native.git
    GIT_TAG 4d69d6b0358e678e3a694ea1bb8404a41770f68e # v2.1.0
    EXCLUDE_FROM_ALL SYSTEM
)
FetchContent_MakeAvailable(mlkem_native)
if (NOT MSVC)
    enable_language(ASM)
endif ()

# A test build with Valgrind's headers marks ML-KEM secrets undefined, so Memcheck flags any branch or index on them.
include(CheckIncludeFile)
check_include_file(valgrind/memcheck.h UCALL_VALGRIND_MEMCHECK_FOUND)
