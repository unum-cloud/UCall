# RISC-V 64 Linux, cross-compiled over the GNU sysroot by the Clang `CC` and `CXX` name, and run under QEMU.
#
# ~~~
#   CC=clang CXX=clang++ cmake --preset linux_riscv64
#   cmake --build --preset linux_riscv64
#   ctest --preset linux_riscv64
# ~~~
#
# Clang, which targets the triple below, scopes StringZilla's RVV kernels per function; GCC 15 cannot on RISC-V, so
# under it the class above serial goes missing. QEMU emulates an RVA23 core with Zacas and 256-bit vectors, which runs
# the `alibaba_c930` class and the RVA23 builds of the distribution's C library, but without Zicbom: QEMU's user mode
# reports it yet traps the `cbo.clean` that ForkUnion's cache hints issue wherever the kernel reports Zicbom.
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR riscv64)
set(CMAKE_C_COMPILER_TARGET riscv64-linux-gnu)
set(CMAKE_CXX_COMPILER_TARGET riscv64-linux-gnu)
set(CMAKE_ASM_COMPILER_TARGET riscv64-linux-gnu)

find_program(ucall_qemu_riscv64_ qemu-riscv64)
if (ucall_qemu_riscv64_)
    set(CMAKE_CROSSCOMPILING_EMULATOR
        "${ucall_qemu_riscv64_};-L;/usr/riscv64-linux-gnu;-cpu;rva23s64,zacas=true,vlen=256,zicbom=false"
    )
endif ()

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
