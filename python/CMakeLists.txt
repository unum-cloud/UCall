# The CPython extension `ucall.lib`, which `scikit-build-core` drives from `pyproject.toml`.

# scikit-build-core names the stable-ABI component for GIL interpreters and leaves it empty for free-threaded ones.
find_package(Python 3.12 REQUIRED COMPONENTS Interpreter Development.Module ${SKBUILD_SABI_COMPONENT})
if (SKBUILD_SABI_VERSION)
    set(ucall_python_sabi_ USE_SABI ${SKBUILD_SABI_VERSION})
endif ()

# Module glue first, then the shared vocabulary, then one file per header of the C interface, then JSON.
python_add_library(
    ucall_python
    MODULE
    WITH_SOABI
    ${ucall_python_sabi_}
    lib.c
    types.c
    server.c
    client.c
    json.c
)

# `ucall/__init__.py` imports it as `ucall.lib`, so the file name is part of the interface.
set_target_properties(
    ucall_python
    PROPERTIES OUTPUT_NAME "lib"
               C_STANDARD 11
               C_STANDARD_REQUIRED ON
               C_VISIBILITY_PRESET hidden
               LINKER_LANGUAGE CXX
)
# Typed handlers, their replies and client calls convert JSON through yyjson.
target_link_libraries(ucall_python PRIVATE ucall::static yyjson::yyjson)
# The module's one export is its init function; the archives linked inside, UCall's own and its siblings', keep their
# symbols to themselves.
set_target_properties(ucall_python PROPERTIES VISIBILITY_INLINES_HIDDEN ON)
target_link_options(
    ucall_python PRIVATE $<$<PLATFORM_ID:Linux,Android,FreeBSD>:LINKER:--exclude-libs,ALL>
    $<$<PLATFORM_ID:Darwin>:LINKER:-exported_symbol,_PyInit_lib>
)
if (NOT MSVC)
    target_compile_options(ucall_python PRIVATE -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers)
endif ()

# Named, or every dependency's own install rules land in the wheel beside the extension.
install(TARGETS ucall_python LIBRARY DESTINATION ucall COMPONENT ucall_python)
