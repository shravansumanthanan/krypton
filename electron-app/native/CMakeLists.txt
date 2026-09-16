cmake_minimum_required(VERSION 3.15)
project(krypton_pqc_addon)

# Set C++17
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Security hardening flags (V-010)
if(NOT MSVC)
  add_compile_options(-fstack-protector-strong -D_FORTIFY_SOURCE=2)
  if(NOT APPLE)
    add_link_options(-Wl,-z,relro -Wl,-z,now)
  endif()
endif()

# 1. Configure liboqs for minimal static build
set(OQS_USE_OPENSSL OFF CACHE BOOL "Do not use OpenSSL" FORCE)
set(OQS_DIST_BUILD ON CACHE BOOL "Build for distribution" FORCE)
# KEM algorithms: ML-KEM-512, ML-KEM-768 (default), ML-KEM-1024
set(OQS_ENABLE_KEM_ml_kem_512  ON CACHE BOOL "" FORCE)
set(OQS_ENABLE_KEM_ml_kem_768  ON CACHE BOOL "" FORCE)
set(OQS_ENABLE_KEM_ml_kem_1024 ON CACHE BOOL "" FORCE)
# DSA algorithms: ML-DSA-44, ML-DSA-65 (default), ML-DSA-87
set(OQS_ENABLE_SIG_ml_dsa_44   ON CACHE BOOL "" FORCE)
set(OQS_ENABLE_SIG_ml_dsa_65   ON CACHE BOOL "" FORCE)
set(OQS_ENABLE_SIG_ml_dsa_87   ON CACHE BOOL "" FORCE)
set(OQS_MINIMAL_BUILD "KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87" CACHE STRING "" FORCE)
set(OQS_BUILD_SHARED_LIBS OFF CACHE BOOL "Build static lib" FORCE)
set(OQS_OPT_TARGET "generic" CACHE STRING "Generic optimizations" FORCE)

if(CMAKE_OSX_ARCHITECTURES STREQUAL "x86_64")
    set(CMAKE_SYSTEM_PROCESSOR "x86_64")
endif()

# Download and add liboqs using FetchContent
include(FetchContent)
FetchContent_Declare(
  liboqs
  GIT_REPOSITORY https://github.com/open-quantum-safe/liboqs.git
  GIT_TAG        0.10.0
)
FetchContent_MakeAvailable(liboqs)

# 2. Get node-addon-api include directory
execute_process(COMMAND node -p "require('node-addon-api').include"
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        OUTPUT_VARIABLE NODE_ADDON_API_DIR
        OUTPUT_STRIP_TRAILING_WHITESPACE)
string(REPLACE "\"" "" NODE_ADDON_API_DIR "${NODE_ADDON_API_DIR}")

# 3. Create the Node Addon library
add_library(${PROJECT_NAME} SHARED src/krypton_pqc_addon.cc)
set_target_properties(${PROJECT_NAME} PROPERTIES PREFIX "" SUFFIX ".node")

# Link and include
target_link_libraries(${PROJECT_NAME} PRIVATE ${CMAKE_JS_LIB} oqs)
target_include_directories(${PROJECT_NAME} PRIVATE 
    ${CMAKE_JS_INC} 
    ${NODE_ADDON_API_DIR} 
    ${liboqs_SOURCE_DIR}/src
    ${liboqs_BINARY_DIR}/include
)

# Mac-specific linkage flags for Node Addons
if(APPLE)
  set_target_properties(${PROJECT_NAME} PROPERTIES LINK_FLAGS "-undefined dynamic_lookup")
endif()
