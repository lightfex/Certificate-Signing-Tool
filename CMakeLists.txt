cmake_minimum_required(VERSION 3.10)
project(sign_cert C)

set(CMAKE_C_STANDARD 99)

# Source files
set(SOURCES sign_cert.c)

# Executable
add_executable(sign_cert ${SOURCES})

# Find OpenSSL package
find_package(OpenSSL REQUIRED)

# Link libraries
target_link_libraries(sign_cert OpenSSL::SSL OpenSSL::Crypto)

# Platform-specific settings
if(WIN32)
    # Windows-specific settings
    message(STATUS "Configuring for Windows")
    # Define OPENSSL_USE_APPLINK to fix OPENSSL_Applink error when using OpenSSL DLLs
    target_compile_definitions(sign_cert PRIVATE OPENSSL_USE_APPLINK)
    # Link against system libraries
    target_link_libraries(sign_cert ws2_32 crypt32)
elseif(UNIX AND NOT APPLE)
    # Linux-specific settings
    message(STATUS "Configuring for Linux")
    target_link_libraries(sign_cert dl)
elseif(APPLE)
    # macOS-specific settings
    message(STATUS "Configuring for macOS")
    target_link_libraries(sign_cert dl)
endif()

# Compiler flags
if(MSVC)
    # MSVC-specific flags
    target_compile_options(sign_cert PRIVATE /W4)
else()
    # GCC/Clang flags
    target_compile_options(sign_cert PRIVATE -Wall -Wextra -O2)
endif()

# Installation
install(TARGETS sign_cert DESTINATION bin)

# Print configuration information
message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "C Compiler: ${CMAKE_C_COMPILER}")
message(STATUS "OpenSSL include: ${OPENSSL_INCLUDE_DIR}")
message(STATUS "OpenSSL libraries: ${OPENSSL_LIBRARIES}")
