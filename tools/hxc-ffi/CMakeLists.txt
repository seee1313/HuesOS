cmake_minimum_required(VERSION 3.16)
project(huesos_hxc_ffi VERSION 0.1.0 LANGUAGES C)

option(HXC_FFI_SHARED "Link against the shared library instead of staticlib" OFF)
option(HXC_FFI_BUILD_SMOKE "Build the C99 smoke test executable" ON)

set(HXC_FFI_ROOT "${CMAKE_CURRENT_SOURCE_DIR}")
set(HXC_FFI_TARGET "" CACHE STRING "Optional Rust target triple for target/<triple>/release")

if(HXC_FFI_TARGET)
    set(HXC_FFI_LIB_DIR "${HXC_FFI_ROOT}/target/${HXC_FFI_TARGET}/release")
else()
    set(HXC_FFI_LIB_DIR "${HXC_FFI_ROOT}/target/release")
endif()

if(HXC_FFI_SHARED)
    add_library(huesos_hxc_ffi SHARED IMPORTED GLOBAL)
    if(WIN32)
        set_target_properties(huesos_hxc_ffi PROPERTIES
            IMPORTED_LOCATION "${HXC_FFI_LIB_DIR}/huesos_hxc_ffi.dll"
            IMPORTED_IMPLIB "${HXC_FFI_LIB_DIR}/huesos_hxc_ffi.dll.lib"
        )
    elseif(APPLE)
        set_target_properties(huesos_hxc_ffi PROPERTIES
            IMPORTED_LOCATION "${HXC_FFI_LIB_DIR}/libhuesos_hxc_ffi.dylib"
        )
    else()
        set_target_properties(huesos_hxc_ffi PROPERTIES
            IMPORTED_LOCATION "${HXC_FFI_LIB_DIR}/libhuesos_hxc_ffi.so"
        )
    endif()
else()
    add_library(huesos_hxc_ffi STATIC IMPORTED GLOBAL)
    target_compile_definitions(huesos_hxc_ffi INTERFACE HXC_STATIC)
    if(WIN32)
        set_target_properties(huesos_hxc_ffi PROPERTIES
            IMPORTED_LOCATION "${HXC_FFI_LIB_DIR}/huesos_hxc_ffi.lib"
        )
        target_link_libraries(huesos_hxc_ffi INTERFACE ws2_32 userenv bcrypt ntdll)
    else()
        set_target_properties(huesos_hxc_ffi PROPERTIES
            IMPORTED_LOCATION "${HXC_FFI_LIB_DIR}/libhuesos_hxc_ffi.a"
        )
        target_link_libraries(huesos_hxc_ffi INTERFACE pthread dl m)
    endif()
endif()

set_target_properties(huesos_hxc_ffi PROPERTIES
    INTERFACE_INCLUDE_DIRECTORIES "${HXC_FFI_ROOT}/include"
)
add_library(huesos::hxc_ffi ALIAS huesos_hxc_ffi)

if(HXC_FFI_BUILD_SMOKE)
    add_executable(hxc_c_smoke "${HXC_FFI_ROOT}/tests/smoke.c")
    set_target_properties(hxc_c_smoke PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON)
    target_link_libraries(hxc_c_smoke PRIVATE huesos::hxc_ffi)
    enable_testing()
    add_test(NAME hxc_c_smoke COMMAND hxc_c_smoke)
endif()
