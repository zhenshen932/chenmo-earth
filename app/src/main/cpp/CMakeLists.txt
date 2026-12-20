cmake_minimum_required(VERSION 3.22.1)
project("core" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(core SHARED
    crypto.cpp
    apk_sig.cpp
    anti_tamper.cpp
    pak_engine.cpp
    native_entry.cpp
)

target_compile_options(core PRIVATE
    -O3
    -fvisibility=hidden
    -fvisibility-inlines-hidden
    -ffunction-sections
    -fdata-sections
    -fno-rtti
    -fno-exceptions
    -fomit-frame-pointer
    -Wall
    -Wextra
    -Wno-unused-parameter
)

target_link_options(core PRIVATE
    -Wl,--gc-sections
    -Wl,--exclude-libs,ALL
    -Wl,-s
)

find_library(z-lib z)
target_link_libraries(core ${z-lib})
