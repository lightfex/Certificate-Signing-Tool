@echo off
REM Build script for Windows
REM This script uses CMake to build the sign_cert tool

echo =========================================
echo Certificate Signing Tool - Windows Build
echo =========================================
echo.

REM Check if CMake is available
where cmake >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
    echo ERROR: CMake not found in PATH
    echo Please install CMake from https://cmake.org/download/
    exit /b 1
)

REM Check if OpenSSL is available
if not defined OPENSSL_ROOT_DIR (
    echo WARNING: OPENSSL_ROOT_DIR not set
    echo Trying to find OpenSSL automatically...
    echo.
    echo If build fails, please install OpenSSL and set OPENSSL_ROOT_DIR
    echo Example: set OPENSSL_ROOT_DIR=C:\Program Files\OpenSSL-Win64
    echo.
)

REM Create build directory
if not exist build mkdir build
cd build

echo Configuring with CMake...
cmake .. -G "Visual Studio 16 2019" -A x64
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo ERROR: CMake configuration failed
    echo.
    echo If OpenSSL is not found, try:
    echo   cmake .. -G "Visual Studio 16 2019" -A x64 -DOPENSSL_ROOT_DIR="C:\Program Files\OpenSSL-Win64"
    echo.
    echo Or install vcpkg and use:
    echo   cmake .. -G "Visual Studio 16 2019" -A x64 -DCMAKE_TOOLCHAIN_FILE=[vcpkg root]\scripts\buildsystems\vcpkg.cmake
    cd ..
    exit /b 1
)

echo.
echo Building...
cmake --build . --config Release
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo ERROR: Build failed
    cd ..
    exit /b 1
)

echo.
echo =========================================
echo Build successful!
echo =========================================
echo.
echo Executable: build\Release\sign_cert.exe
echo.
echo Run 'build\Release\sign_cert.exe --help' for usage information
echo.

cd ..
