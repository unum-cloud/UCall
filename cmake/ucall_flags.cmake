# The warning flags and sanitizers UCall's own targets take through `ucall_warnings` and `ucall_sanitizers`.

# Warnings apply to UCall's own targets only, so fetched dependencies build with their own flags.
# Only C and C++ units take them, since nvcc rejects the host spellings.
# The C interface takes named arguments as partially designated structs, leaving the rest zeroed.
add_library(ucall_warnings INTERFACE)
if (MSVC)
    # `/W4` is the level `-Wall -Wextra` reach elsewhere, and C4068 is the unknown pragma the other compilers skip.
    # C4996 flags the portable C library calls MSVC deprecates in favour of its own `_s` spellings.
    target_compile_options(ucall_warnings INTERFACE "$<$<COMPILE_LANGUAGE:C,CXX>:/W4;/wd4068;/wd4996;/bigobj>")
    # The conformance switches MSVC leaves off by default, which every other supported compiler behaves as.
    target_compile_options(ucall_warnings INTERFACE "$<$<COMPILE_LANGUAGE:C,CXX>:/Zc:preprocessor;/utf-8>")
    # The C compiler rejects the two that exist only for C++.
    target_compile_options(ucall_warnings INTERFACE "$<$<COMPILE_LANGUAGE:CXX>:/permissive-;/Zc:__cplusplus>")
    if (UCALL_WERROR)
        target_compile_options(ucall_warnings INTERFACE "$<$<COMPILE_LANGUAGE:C,CXX>:/WX>")
    endif ()
else ()
    target_compile_options(
        ucall_warnings
        INTERFACE
            "$<$<COMPILE_LANGUAGE:C,CXX>:-Wall;-Wextra;-Wno-unknown-pragmas;-Wno-missing-field-initializers>"
            # CPython's slot tables store functions as `void *`, which POSIX guarantees and ISO C's pedantic mode rejects.
            "$<$<AND:$<COMPILE_LANGUAGE:C,CXX>,$<NOT:$<STREQUAL:$<TARGET_PROPERTY:TYPE>,MODULE_LIBRARY>>>:-Wpedantic>"
            "$<$<AND:$<COMPILE_LANGUAGE:C,CXX>,$<CXX_COMPILER_ID:Clang,AppleClang>>:-Wdocumentation>"
    )
    if (UCALL_WERROR)
        target_compile_options(ucall_warnings INTERFACE "$<$<COMPILE_LANGUAGE:C,CXX>:-Werror>")
    endif ()
endif ()

# Sanitizers instrument UCall's own targets and the sibling headers they compile.
# Fetched dependencies keep their own flags, and `ucall_siblings.cmake` hands the choice to the siblings' switches.
# The build type alone picks the optimization level, so an instrumented RelWithDebInfo build stays comparable.
# The frame pointer only matters where the units compile, and MSVC links its sanitizer runtime by itself.
add_library(ucall_sanitizers INTERFACE)
if (UCALL_BUILD_SANITIZERS STREQUAL "address")
    if (MSVC)
        set(ucall_sanitizer_flags_ /fsanitize=address)
    else ()
        set(ucall_sanitizer_flags_ -fsanitize=address,undefined)
    endif ()
elseif (UCALL_BUILD_SANITIZERS STREQUAL "thread")
    if (MSVC)
        message(FATAL_ERROR "MSVC has no ThreadSanitizer, so UCALL_BUILD_SANITIZERS=thread needs Clang or GCC")
    endif ()
    set(ucall_sanitizer_flags_ -fsanitize=thread)
elseif (NOT UCALL_BUILD_SANITIZERS STREQUAL "off")
    message(FATAL_ERROR "UCALL_BUILD_SANITIZERS is off, address or thread, not '${UCALL_BUILD_SANITIZERS}'")
endif ()
if (ucall_sanitizer_flags_ AND MSVC)
    target_compile_options(ucall_sanitizers INTERFACE "$<$<COMPILE_LANGUAGE:C,CXX>:${ucall_sanitizer_flags_}>")
elseif (ucall_sanitizer_flags_)
    target_compile_options(
        ucall_sanitizers INTERFACE "$<$<COMPILE_LANGUAGE:C,CXX>:${ucall_sanitizer_flags_};-fno-omit-frame-pointer>"
    )
    target_link_options(ucall_sanitizers INTERFACE "$<$<LINK_LANGUAGE:C,CXX>:${ucall_sanitizer_flags_}>")
endif ()

# Shipped objects name no build paths, so two checkouts build the same bytes.
set(ucall_path_map_ "$<IF:$<CXX_COMPILER_ID:MSVC>,/pathmap:,-ffile-prefix-map=>${PROJECT_SOURCE_DIR}=.")
add_compile_options("$<$<CONFIG:Release,MinSizeRel>:$<$<COMPILE_LANGUAGE:C,CXX>:${ucall_path_map_}>>")

# The presets' build types, set before any dependency joins, so fetched units compile alike.
set(CMAKE_C_FLAGS_CHECK "-O0 -g0 -DNDEBUG")
set(CMAKE_CXX_FLAGS_CHECK "-O0 -g0 -DNDEBUG")
set(CMAKE_C_FLAGS_PROFILE "-O3 -g -DNDEBUG")
set(CMAKE_CXX_FLAGS_PROFILE "-O3 -g -DNDEBUG")
if (MSVC AND CMAKE_BUILD_TYPE MATCHES "^(Check|Profile)$")
    message(FATAL_ERROR "MSVC rejects the Clang levels of the ${CMAKE_BUILD_TYPE} build type; name Debug, Release, "
                        "RelWithDebInfo or MinSizeRel"
    )
endif ()
