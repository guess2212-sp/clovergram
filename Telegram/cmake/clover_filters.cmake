# This file is part of CloverGram (HorusGram Desktop fork).
# Builds the Rust `clover_filters` staticlib and links it into Telegram.

set(clover_filters_root "${CMAKE_CURRENT_SOURCE_DIR}/../rust/clover_filters")
set(clover_filters_manifest "${clover_filters_root}/Cargo.toml")
set(clover_filters_include "${clover_filters_root}/include")
set(clover_filters_target_dir "${CMAKE_CURRENT_BINARY_DIR}/clover_filters_target")

option(CLOVER_FILTERS_USE_UMBRELLA "Link clover_filters symbols from tdesktop_rust umbrella staticlib" ON)
option(CLOVER_FILTERS_PREBUILT_LIB "Optional prebuilt path to clover_filters static library" "")

if (CLOVER_FILTERS_USE_UMBRELLA AND WIN32)
    # tdesktop_rust already embeds clover_filters (single Rust std runtime).
    target_include_directories(Telegram PRIVATE "${clover_filters_include}")
    target_link_libraries(Telegram PRIVATE
        kernel32
        ntdll
        dbghelp
        synchronization
        ws2_32
        bcrypt
        crypt32
        userenv
        advapi32
    )
    return()
endif()

if (CLOVER_FILTERS_PREBUILT_LIB)
    set(clover_filters_lib_path "${CLOVER_FILTERS_PREBUILT_LIB}")
    add_library(clover_filters STATIC IMPORTED GLOBAL)
    set_target_properties(clover_filters PROPERTIES
        IMPORTED_LOCATION "${clover_filters_lib_path}"
    )
else()
    find_program(CLOVER_CARGO cargo
        HINTS
            "$ENV{CARGO_HOME}/bin"
            "$ENV{USERPROFILE}/.cargo/bin"
            "$ENV{HOME}/.cargo/bin"
            "/opt/cargo/bin"
    )
    if (NOT CLOVER_CARGO)
        message(FATAL_ERROR "cargo was not found. Install Rust stable toolchain (https://rustup.rs) or pass -DCLOVER_FILTERS_PREBUILT_LIB=...")
    endif()

    set(clover_cargo_args build --release --manifest-path "${clover_filters_manifest}" --target-dir "${clover_filters_target_dir}")
    set(clover_cargo_env)

    if (WIN32)
        if (build_winarm)
            set(clover_rust_target "aarch64-pc-windows-msvc")
        elseif (CMAKE_SIZEOF_VOID_P EQUAL 8)
            set(clover_rust_target "x86_64-pc-windows-msvc")
        else()
            set(clover_rust_target "i686-pc-windows-msvc")
        endif()
        list(APPEND clover_cargo_args --target "${clover_rust_target}")
        set(clover_filters_lib_path "${clover_filters_target_dir}/${clover_rust_target}/release/clover_filters.lib")
        if (MSVC)
            list(APPEND clover_cargo_env "RUSTFLAGS=-C target-feature=+crt-static")
        endif()
    else()
        set(clover_filters_lib_path "${clover_filters_target_dir}/release/libclover_filters.a")
    endif()

    set(clover_filters_sources
        "${clover_filters_manifest}"
        "${clover_filters_include}/clover_filters.h"
        "${clover_filters_root}/src/argon2id.rs"
        "${clover_filters_root}/src/lib.rs"
        "${clover_filters_root}/src/order.rs"
        "${clover_filters_root}/src/store.rs"
        "${clover_filters_root}/src/vault.rs"
    )

    if (clover_cargo_env)
        set(clover_build_cmd ${CMAKE_COMMAND} -E env ${clover_cargo_env} "${CLOVER_CARGO}" ${clover_cargo_args})
    else()
        set(clover_build_cmd "${CLOVER_CARGO}" ${clover_cargo_args})
    endif()

    add_custom_command(
        OUTPUT "${clover_filters_lib_path}"
        COMMAND ${clover_build_cmd}
        DEPENDS ${clover_filters_sources}
        COMMENT "Building Rust clover_filters static library"
        VERBATIM
    )

    add_custom_target(clover_filters_rust
        DEPENDS "${clover_filters_lib_path}"
    )

    add_library(clover_filters STATIC IMPORTED GLOBAL)
    set_target_properties(clover_filters PROPERTIES
        IMPORTED_LOCATION "${clover_filters_lib_path}"
    )
    add_dependencies(clover_filters clover_filters_rust)
endif()

target_include_directories(Telegram PRIVATE "${clover_filters_include}")
target_link_libraries(Telegram PRIVATE clover_filters)

if (WIN32)
    target_link_libraries(Telegram PRIVATE
        kernel32
        ntdll
        dbghelp
        synchronization
        ws2_32
        bcrypt
        crypt32
        userenv
        advapi32
    )
elseif (UNIX AND NOT APPLE)
    target_link_libraries(Telegram PRIVATE
        dl
        pthread
        m
    )
endif()
