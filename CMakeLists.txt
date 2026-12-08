cmake_minimum_required(VERSION 4.3)
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" ucall_version_name_ LIMIT_COUNT 1)
# `project()` takes the numeric core alone, so a candidate's suffix stays in the name.
if (NOT ucall_version_name_ MATCHES "^([0-9]+\\.[0-9]+\\.[0-9]+)")
    message(FATAL_ERROR "VERSION must start with MAJOR.MINOR.PATCH, not '${ucall_version_name_}'")
endif ()
project(
    ucall
    VERSION ${CMAKE_MATCH_1}
    LANGUAGES C CXX
    DESCRIPTION "HTTP and Noise clients and servers with capability-specialized I/O backends"
    HOMEPAGE_URL "https://www.unum.cloud/docs/ucall"
)

# The floors are the newest GCC and Clang an Ubuntu LTS packages; the Android NDK pins a Clang of its own.
foreach (language_ C CXX)
    set(compiler_ "${CMAKE_${language_}_COMPILER_ID}")
    set(version_ "${CMAKE_${language_}_COMPILER_VERSION}")
    if (compiler_ STREQUAL "GNU" AND version_ VERSION_LESS 15)
        message(FATAL_ERROR "${language_} needs GCC 15 or newer, not ${version_}")
    elseif (
        compiler_ STREQUAL "Clang"
        AND NOT ANDROID
        AND version_ VERSION_LESS 22
    )
        message(FATAL_ERROR "${language_} needs Clang 22 or newer, not ${version_}")
    elseif (compiler_ STREQUAL "MSVC" AND MSVC_VERSION VERSION_LESS 1950)
        message(FATAL_ERROR "${language_} needs Visual Studio 2026 or newer, not MSVC ${version_}")
    endif ()
endforeach ()

# Each UCall target declares its own language level, so fetched dependencies build at the standard they pick.
set(CMAKE_CXX_EXTENSIONS NO)
# No target uses C++20 modules, and a Clang installed without `clang-scan-deps` would fail every C++ unit.
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

# Each kernel facility is a tri-state: AUTO passes nothing, so `c/ucall/types.h` derives it from the target alone, while
# ON and OFF pass `=1` or `=0`, and the header refuses an operating system lacking it. io_uring needs liburing linked,
# so it stays a plain switch, on for Linux.
foreach (facility_ UCALL_WITH_POSIX UCALL_WITH_LINUX_EPOLLAIO UCALL_WITH_BSD_KQUEUE UCALL_WITH_WINDOWS_IOCP
                   UCALL_WITH_WINDOWS_RIO
)
    set(${facility_}
        "AUTO"
        CACHE STRING "Compile the engine: AUTO, ON or OFF"
    )
    set_property(CACHE ${facility_} PROPERTY STRINGS "AUTO;ON;OFF")
    if (${facility_} STREQUAL "AUTO")
        continue()
    elseif (${facility_})
        list(APPEND ucall_facility_definitions_ ${facility_}=1)
    else ()
        list(APPEND ucall_facility_definitions_ ${facility_}=0)
    endif ()
endforeach ()
if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(ucall_linux_ ON)
endif ()
option(UCALL_WITH_LINUX_URING "Include Linux io_uring 6.12 and 6.18 backends" ${ucall_linux_})
option(UCALL_BUILD_PYTHON "Build the CPython extension; `pyproject.toml` switches it on" OFF)
option(UCALL_BUILD_EXAMPLES "Build the hello, echo, ledger, key-value, and inference examples" OFF)
option(UCALL_BUILD_BENCH "Build HTTP client and server benchmarks" OFF)
option(UCALL_BUILD_TOOLS "Build the `ucall` command-line client in tools/" OFF)
option(UCALL_BUILD_TEST "Build C ABI and native correctness tests" OFF)
option(UCALL_BUILD_FUZZ "Build libFuzzer harnesses for the parsers; needs Clang" OFF)
option(UCALL_BUILD_LIBRARIES "Compile ucall_static and ucall_shared in the default build and install them" OFF)
option(UCALL_BUILD_STUB "Compile a stand-in for the C interface that serves no network" OFF)
option(UCALL_INSTALL "Install the C headers, libraries and CMake package" ${PROJECT_IS_TOP_LEVEL})
option(UCALL_INSTALL_HEADER "Install include/ucall/ and export ucall::header, with the siblings it includes" OFF)
option(UCALL_WERROR "Treat compiler warnings as errors" OFF)
set(UCALL_BUILD_SANITIZERS
    "off"
    CACHE STRING "Sanitizers for UCall's own targets: off, address (with undefined) or thread"
)
set_property(CACHE UCALL_BUILD_SANITIZERS PROPERTY STRINGS off address thread)
# Seeded from the environment at the first configure, so `cargo` and `scikit-build-core` honour `UCALL_MARCH=native`.
set(UCALL_MARCH
    "$ENV{UCALL_MARCH}"
    CACHE STRING "The `-march` floor of the own units and the siblings: empty, an ISA level, native, or a CPU name"
)
option(UCALL_MULTIVERSIONED "Keep every CPU class the toolchain compiles, or only the best ones UCALL_MARCH implies" ON)

include(cmake/ucall_flags.cmake)
# The library reports failures through statuses, so no unit of UCall's own throws or unwinds.
if (NOT MSVC)
    target_compile_options(ucall_warnings INTERFACE $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>)
endif ()

# Make Release by default
get_property(ucall_multi_config_ GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if (NOT ucall_multi_config_ AND NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif ()

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
foreach (configuration_ DEBUG RELEASE RELWITHDEBINFO MINSIZEREL)
    set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_${configuration_} "${CMAKE_BINARY_DIR}")
    set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY_${configuration_} "${CMAKE_BINARY_DIR}")
    set(CMAKE_LIBRARY_OUTPUT_DIRECTORY_${configuration_} "${CMAKE_BINARY_DIR}")
endforeach ()

message(STATUS "Running on OS: ${CMAKE_SYSTEM_NAME}")

if (CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fmax-errors=1")
endif ()

if (PROJECT_IS_TOP_LEVEL AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/.git")
    execute_process(
        COMMAND git config core.hooksPath .githooks
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
        OUTPUT_QUIET ERROR_QUIET
    )
endif ()

include(FetchContent)
include(GNUInstallDirs)
find_package(Threads REQUIRED)

set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# An installed core's imported targets would collide with in-tree ones, so a binding over it builds nothing else.
set(UCALL_LIBRARY_DIR
    ""
    CACHE PATH "The lib/ of an installed portable core, which bindings wrap instead of a build"
)
if (UCALL_LIBRARY_DIR)
    find_package(ucall CONFIG REQUIRED PATHS "${UCALL_LIBRARY_DIR}/cmake/ucall" NO_DEFAULT_PATH)
    if (UCALL_BUILD_PYTHON)
        include(cmake/yyjson.cmake)
        add_subdirectory(python)
    endif ()
    return()
endif ()

include(cmake/ucall_siblings.cmake)
# The floor lands after the siblings, so MSVC's `native` reads which capabilities StringZilla found this host runs.
set(ucall_native_probe_library_ stringzilla)
set(ucall_native_probe_capabilities_ icelake skylake haswell neon)
include(cmake/ucall_platform.cmake)

if (UCALL_WITH_LINUX_URING)
    include(cmake/liburing.cmake)
endif ()

# Suites, benchmarks, examples and the command-line client print through {fmt}, as the sibling projects' do.
if (UCALL_BUILD_TEST
    OR UCALL_BUILD_BENCH
    OR UCALL_BUILD_EXAMPLES
    OR UCALL_BUILD_TOOLS
    OR (UCALL_INSTALL AND UCALL_BUILD_LIBRARIES)
)
    include(cmake/fmt.cmake)
endif ()

# Both flavors compile the same units, and their C interface lives in `c/ucall`, which `ucall::abi` names alone.
if (NOT UCALL_BUILD_LIBRARIES)
    set(ucall_library_exclusion_ EXCLUDE_FROM_ALL)
endif ()
set(ucall_sources_ src/lib.cpp src/types.cpp src/secure_tunnel.cpp)
add_library(ucall_static STATIC ${ucall_library_exclusion_} ${ucall_sources_})
add_library(ucall_shared SHARED ${ucall_library_exclusion_} ${ucall_sources_})
add_library(ucall::static ALIAS ucall_static)
add_library(ucall::shared ALIAS ucall_shared)
add_library(ucall_abi INTERFACE)
add_library(ucall::abi ALIAS ucall_abi)
set_target_properties(ucall_static PROPERTIES EXPORT_NAME static)
set_target_properties(ucall_shared PROPERTIES EXPORT_NAME shared)
set_target_properties(ucall_abi PROPERTIES EXPORT_NAME abi)
# MSVC reads BOM-less UTF-8 in the system code page, so consumers of these Unicode-commented headers need `/utf-8`.
target_compile_options(
    ucall_abi INTERFACE "$<$<OR:$<COMPILE_LANG_AND_ID:C,MSVC>,$<COMPILE_LANG_AND_ID:CXX,MSVC>>:/utf-8>"
)
target_include_directories(
    ucall_abi INTERFACE $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/c>
                        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

add_library(ucall_engine_ INTERFACE)
set_target_properties(ucall_engine_ PROPERTIES EXPORT_NAME engine_)
target_include_directories(ucall_engine_ INTERFACE $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>)
target_compile_features(ucall_engine_ INTERFACE cxx_std_23)
target_link_libraries(
    ucall_engine_ INTERFACE ucall_abi forkunion::header $<BUILD_INTERFACE:forkunion::cpu_capabilities_compiled>
                            smashtable::header stringzilla::header
)
add_library(ucall_header INTERFACE)
add_library(ucall::header ALIAS ucall_header)
set_target_properties(ucall_header PROPERTIES EXPORT_NAME header)
target_link_libraries(ucall_header INTERFACE ucall_engine_)
target_compile_definitions(ucall_header INTERFACE UCALL_HEADER_ONLY=1 ${ucall_facility_definitions_})
if (CMAKE_SIZEOF_VOID_P EQUAL 4 AND CMAKE_SYSTEM_NAME MATCHES "^(Linux|Android)$")
    target_compile_definitions(ucall_engine_ INTERFACE _FILE_OFFSET_BITS=64)
endif ()
if (WIN32)
    set(ucall_windows_libraries_ bcrypt ws2_32 mswsock ntdll iphlpapi)
    target_link_libraries(ucall_header INTERFACE ${ucall_windows_libraries_})
endif ()
if (UCALL_WITH_LINUX_URING)
    target_link_libraries(ucall_header INTERFACE uring::uring)
    target_compile_definitions(ucall_header INTERFACE UCALL_WITH_LINUX_URING=1)
endif ()

function (ucall_setup_library target_ scope_)
    target_include_directories(${target_} PRIVATE "${PROJECT_SOURCE_DIR}/src")
    target_compile_features(${target_} ${scope_} cxx_std_23)
    target_compile_definitions(${target_} PRIVATE UCALL_VERSION_NAME="${ucall_version_name_}")
    target_compile_definitions(${target_} ${scope_} ${ucall_facility_definitions_})
    target_link_libraries(
        ${target_}
        PUBLIC ucall_abi
        PRIVATE Threads::Threads $<BUILD_INTERFACE:ucall_sanitizers> $<BUILD_INTERFACE:ucall_warnings>
                $<BUILD_INTERFACE:stringzilla::cpu_capabilities_compiled>
    )
    target_link_libraries(${target_} PRIVATE $<BUILD_INTERFACE:ucall_engine_>)
    # The C ABI is all a binary linking either flavor may export; UCALL_EXPORT marks it.
    set_target_properties(
        ${target_}
        PROPERTIES C_VISIBILITY_PRESET hidden
                   CXX_VISIBILITY_PRESET hidden
                   VISIBILITY_INLINES_HIDDEN ON
    )
    if (NOT MSVC)
        target_compile_options(${target_} ${scope_} $<$<COMPILE_LANGUAGE:CXX>:-fno-strict-aliasing>)
    endif ()
    if (WIN32)
        target_link_libraries(${target_} PRIVATE ${ucall_windows_libraries_})
    endif ()
    if (UCALL_WITH_LINUX_URING)
        target_link_libraries(${target_} ${scope_} uring::uring)
        target_compile_definitions(${target_} ${scope_} UCALL_WITH_LINUX_URING=1)
    endif ()
endfunction ()
ucall_setup_library(ucall_static PUBLIC)
ucall_setup_library(ucall_shared PRIVATE)
# A C program links the archive with the C driver, which leaves out the C++ runtime the library needs.
target_link_libraries(ucall_static INTERFACE $<$<LINK_LANGUAGE:C>:${CMAKE_CXX_IMPLICIT_LINK_LIBRARIES}>)
# The archive's consumers call it directly, so on Windows only the shared library exports and its consumers import.
target_compile_definitions(
    ucall_shared
    PRIVATE UCALL_EXPORTING=1
    INTERFACE UCALL_SHARED=1
)
# The linker hides what hidden visibility misses: the standard library templates its headers declare visible.
if (APPLE)
    target_link_options(ucall_shared PRIVATE "LINKER:-exported_symbol,_ucall_*")
elseif (CMAKE_SYSTEM_NAME MATCHES "^(Linux|Android|FreeBSD)$")
    file(WRITE "${PROJECT_BINARY_DIR}/ucall_shared.map" "{\n  global: ucall_*;\n  local: *;\n};\n")
    target_link_options(ucall_shared PRIVATE "LINKER:--version-script=${PROJECT_BINARY_DIR}/ucall_shared.map")
endif ()
# `SOVERSION` holds the major alone, the only break the C ABI admits.
set_target_properties(ucall_shared PROPERTIES VERSION ${PROJECT_VERSION} SOVERSION ${PROJECT_VERSION_MAJOR})

# One compiled class per distinct native kernel bundle, declared over every StringZilla and ForkUnion capability its
# kits and atomics use, oldest first, `serial` over none. A class exists when each of them is compiled. Its unit
# compiles at the floor: StringZilla's header-only kernels declare their own target pragmas and ForkUnion spells its
# instructions in assembly, so no shared inline function is emitted with a class's instruction set. A multiversioned
# build keeps every class that exists. A monoversioned one keeps none of them, serial included, and compiles the
# `monoversioned` class instead, over every capability the libraries enabled. Every gate is `UCALL_TARGET_<CLASS>`. A
# kept class also keeps its X25519 kit: the last of Haswell and NEON among its capabilities, else serial, and its
# ML-KEM-768 kit: the last of Haswell, NEON, Power VSX and RVV among them, else serial.
function (ucall_cpu_variant class_ target_macro_)
    set(kept_ FALSE)
    if (UCALL_MULTIVERSIONED OR class_ STREQUAL "monoversioned")
        set(kept_ TRUE)
    endif ()
    foreach (capability_ IN LISTS ARGN)
        if (NOT stringzilla_target_${capability_}_compiled AND NOT forkunion_target_${capability_}_compiled)
            set(kept_ FALSE)
        endif ()
    endforeach ()
    set(ucall_class_${class_}_kept_
        ${kept_}
        PARENT_SCOPE
    )
    if (kept_)
        target_compile_definitions(ucall_static PRIVATE UCALL_TARGET_${target_macro_}=1)
        target_compile_definitions(ucall_shared PRIVATE UCALL_TARGET_${target_macro_}=1)
        target_sources(ucall_static PRIVATE src/variants_${class_}.cpp)
        target_sources(ucall_shared PRIVATE src/variants_${class_}.cpp)
        set(x25519_ serial)
        set(mlkem768_ serial)
        foreach (kit_ haswell neon powervsx rvv)
            if (NOT kit_ IN_LIST ARGN AND NOT (class_ STREQUAL "monoversioned" AND stringzilla_target_${kit_}_compiled))
                continue()
            endif ()
            set(mlkem768_ ${kit_})
            if (kit_ MATCHES "^(haswell|neon)$")
                set(x25519_ ${kit_})
            endif ()
        endforeach ()
        set(ucall_x25519_${x25519_}_kept_
            TRUE
            PARENT_SCOPE
        )
        set(ucall_mlkem768_${mlkem768_}_kept_
            TRUE
            PARENT_SCOPE
        )
    else ()
        target_compile_definitions(ucall_static PRIVATE UCALL_TARGET_${target_macro_}=0)
        target_compile_definitions(ucall_shared PRIVATE UCALL_TARGET_${target_macro_}=0)
    endif ()
endfunction ()

ucall_cpu_variant(serial SERIAL)
ucall_cpu_variant(intel_haswell INTEL_HASWELL westmere haswell)
ucall_cpu_variant(intel_skylake INTEL_SKYLAKE westmere haswell skylake)
ucall_cpu_variant(
    intel_icelake
    INTEL_ICELAKE
    westmere
    goldmont
    haswell
    skylake
    icelake
)
ucall_cpu_variant(intel_alder INTEL_ALDER westmere goldmont haswell)
ucall_cpu_variant(aws_g2 AWS_G2 neon neonaes neonsha arm64_lse)
ucall_cpu_variant(
    aws_g5
    AWS_G5
    neon
    neonaes
    neonsha
    arm64_lse
    arm64_rcpc
)
ucall_cpu_variant(
    apple_m4
    APPLE_M4
    neon
    neonaes
    neonsha
    arm64_lse
    arm64_rcpc
    arm64_wfet
)
ucall_cpu_variant(alibaba_c930 ALIBABA_C930 rvv riscv64_wrs riscv64_zacas)
ucall_cpu_variant(ibm_power10 IBM_POWER10 powervsx ppc64_pause ppc64_amo)

if (UCALL_MARCH)
    set(ucall_floor_ "${UCALL_MARCH}")
else ()
    set(ucall_floor_ "the portable floor")
endif ()
if (UCALL_MULTIVERSIONED)
    target_compile_definitions(ucall_static PRIVATE UCALL_TARGET_MONOVERSIONED=0)
    target_compile_definitions(ucall_shared PRIVATE UCALL_TARGET_MONOVERSIONED=0)
    message(STATUS "UCall: multiversioned above ${ucall_floor_}")
else ()
    get_property(stringzilla_capabilities_compiled_ GLOBAL PROPERTY stringzilla_capabilities_compiled)
    get_property(forkunion_capabilities_compiled_ GLOBAL PROPERTY forkunion_capabilities_compiled)
    message(
        STATUS
            "UCall: monoversioned for ${ucall_floor_}: ${stringzilla_capabilities_compiled_};${forkunion_capabilities_compiled_}"
    )
    ucall_cpu_variant(monoversioned MONOVERSIONED)
endif ()

# One unit per X25519 kit a kept class runs, apart from class units, keeps throughput flags off constant-time kernels.
foreach (kit_ serial haswell neon)
    if (NOT ucall_x25519_${kit_}_kept_)
        continue()
    endif ()
    target_sources(ucall_static PRIVATE src/crypto_x25519_${kit_}.cpp)
    target_sources(ucall_shared PRIVATE src/crypto_x25519_${kit_}.cpp)
    if (NOT kit_ STREQUAL "serial" AND NOT stringzilla_target_${kit_}_implied)
        set_source_files_properties(
            src/crypto_x25519_${kit_}.cpp PROPERTIES COMPILE_OPTIONS "${stringzilla_target_${kit_}_flags}"
        )
    endif ()
endforeach ()

# One unmodified mlkem-native per ML-KEM-768 kit a kept class runs, under its rung's backend, plus the unit wrapping it.
# Serial is always kept, as the suites drive it. Each prefix stays outside the exported `ucall_*` names, since the
# vendor's assembly symbols ignore hidden visibility.
include(cmake/ucall_mlkem_native.cmake)
# MSVC assembles no GNU `.S`, so it builds the C backend; Memcheck builds mark the vendor's own secrets.
set(ucall_mlkem768_definitions_
    MLK_CONFIG_PARAMETER_SET=768 MLK_CONFIG_NO_RANDOMIZED_API $<$<BOOL:${MSVC}>:MLK_CONFIG_NO_ASM>
    $<$<AND:$<BOOL:${UCALL_BUILD_TEST}>,$<BOOL:${UCALL_VALGRIND_MEMCHECK_FOUND}>>:MLK_CONFIG_CT_TESTING_ENABLED>
)
set(ucall_mlkem768_sources_ ${mlkem_native_SOURCE_DIR}/mlkem/mlkem_native.c
                            $<$<NOT:$<BOOL:${MSVC}>>:${mlkem_native_SOURCE_DIR}/mlkem/mlkem_native_asm.S>
)
set(ucall_mlkem768_serial_kept_ TRUE)
foreach (kit_ serial haswell neon powervsx rvv)
    # The crypto suite reaches every rung StringZilla compiled, kept by a class or not.
    if (NOT ucall_mlkem768_${kit_}_kept_ AND NOT (UCALL_BUILD_TEST AND stringzilla_target_${kit_}_compiled))
        continue()
    endif ()
    set(definitions_
        ${ucall_mlkem768_definitions_} MLK_CONFIG_NAMESPACE_PREFIX=unum_ucall_mlkem_${kit_}
        $<$<NOT:$<STREQUAL:${kit_},serial>>:MLK_CONFIG_USE_NATIVE_BACKEND_ARITH>
        $<$<NOT:$<STREQUAL:${kit_},serial>>:MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202>
    )
    add_library(ucall_mlkem768_${kit_} OBJECT EXCLUDE_FROM_ALL ${ucall_mlkem768_sources_})
    target_include_directories(ucall_mlkem768_${kit_} PRIVATE ${mlkem_native_SOURCE_DIR}/mlkem)
    target_compile_definitions(ucall_mlkem768_${kit_} PRIVATE ${definitions_})
    set_target_properties(ucall_mlkem768_${kit_} PROPERTIES C_VISIBILITY_PRESET hidden)
    target_compile_options(ucall_mlkem768_${kit_} PRIVATE ${ucall_target_arch_flags_})
    if (NOT kit_ STREQUAL "serial" AND NOT stringzilla_target_${kit_}_implied)
        target_compile_options(ucall_mlkem768_${kit_} PRIVATE ${stringzilla_target_${kit_}_flags})
    endif ()
    foreach (library_ ucall_static ucall_shared)
        target_sources(${library_} PRIVATE src/crypto_mlkem768_${kit_}.cpp $<TARGET_OBJECTS:ucall_mlkem768_${kit_}>)
    endforeach ()
    set_source_files_properties(
        src/crypto_mlkem768_${kit_}.cpp PROPERTIES COMPILE_DEFINITIONS "${definitions_}"
                                                   INCLUDE_DIRECTORIES ${mlkem_native_SOURCE_DIR}/mlkem
    )
endforeach ()

if (UCALL_BUILD_EXAMPLES)
    foreach (example_ echo ledger redis inference)
        add_executable(ucall_example_${example_} examples/${example_}/server.cpp)
        target_include_directories(ucall_example_${example_} PRIVATE tools)
        target_link_libraries(
            ucall_example_${example_} PRIVATE ucall::cpp forkunion::static smashtable::header fmt::fmt ucall_warnings
        )
    endforeach ()
    target_link_libraries(ucall_example_echo PRIVATE stringzilla::cpp)
    target_link_libraries(ucall_example_redis PRIVATE stringzilla::cpp)
    target_link_libraries(ucall_example_inference PRIVATE numkong::cpp)
    add_executable(ucall_example_hello examples/hello.c)
    target_link_libraries(ucall_example_hello PRIVATE ucall_static ucall_warnings)
endif ()
# The command-line client builds on request and with the installed libraries, where it joins the SDK.
if (UCALL_BUILD_TOOLS OR (UCALL_INSTALL AND UCALL_BUILD_LIBRARIES))
    add_executable(ucall_cli tools/ucall.cpp)
    set_target_properties(ucall_cli PROPERTIES OUTPUT_NAME ucall)
    target_include_directories(ucall_cli PRIVATE tools)
    target_link_libraries(ucall_cli PRIVATE ucall_static ucall_header fmt::fmt ucall_warnings)
endif ()
if (UCALL_BUILD_BENCH)
    add_executable(ucall_bench_http bench/http.cpp)
    add_executable(ucall_bench_server bench/ucall_server.cpp)
    foreach (bench_ ucall_bench_http ucall_bench_server)
        target_include_directories(${bench_} PRIVATE tools)
        target_link_libraries(${bench_} PRIVATE ucall_static forkunion::static fmt::fmt ucall_warnings)
    endforeach ()
    target_link_libraries(ucall_bench_http PRIVATE ucall_header)
    target_link_libraries(ucall_bench_server PRIVATE ucall::cpp smashtable::header)
    # The zero-copy sweep drives io_uring itself, so it builds where the ring queues do.
    if (UCALL_WITH_LINUX_URING)
        add_executable(ucall_bench_zero_copy_sends bench/zero_copy_sends.cpp)
        target_include_directories(ucall_bench_zero_copy_sends PRIVATE tools)
        target_link_libraries(
            ucall_bench_zero_copy_sends PRIVATE ucall_static ucall_header uring::uring fmt::fmt ucall_warnings
        )
    endif ()
endif ()
if (UCALL_BUILD_PYTHON)
    include(cmake/yyjson.cmake)
    add_subdirectory(python)
endif ()

if (UCALL_BUILD_STUB)
    add_subdirectory(src_stub)
endif ()
if (UCALL_BUILD_TEST)
    enable_testing()
    add_subdirectory(test)
    add_subdirectory(c)
endif ()
add_subdirectory(cpp)

# `find_package(ucall)` names the C headers `ucall::abi`, the C++ SDK carrying them and the archive `ucall::cpp`, and
# the libraries `ucall::static` and `ucall::shared`, all in the `sdk` component with the `ucall` command-line client.
# The archive's consumers link the liburing it was built with, installed beside it as `ucall::uring`. The SDK links the
# archive, so it installs only beside the libraries. `ucall::header` installs only on request, with the siblings.
if (TARGET uring AND (UCALL_BUILD_LIBRARIES OR UCALL_INSTALL_HEADER))
    set(ucall_installed_uring_ uring)
endif ()
if (UCALL_BUILD_LIBRARIES)
    set(ucall_installed_libraries_ ucall_cpp ucall_static ucall_shared)
    set(ucall_install_programs_ ucall_cli)
endif ()
set(ucall_install_sdk_targets_ ucall_abi ${ucall_installed_libraries_} ${ucall_installed_uring_})
include(cmake/ucall_install.cmake)
