@echo off
chcp 65001 >nul
setlocal enabledelayedexpansion
pushd "%~dp0"

echo ========================================
echo   MCPE Server Proxy - Cross Compile
echo ========================================
echo.

:: 设置变量
set "PROJECT_NAME=mcpeserverproxy"
set "BUILD_DIR=build"
set "WEB_DIR=web"
set "DIST_DIR=internal\api\dist"
set "MAIN_FILE=main.go"
:: 单一构建：全部协议 + 网页面板 + SQLite + 全部代理模式。
:: no_easytier/no_zerotier 只排除两个 MCPE 用不到的虚拟组网适配器。
set "BUILD_TAGS=with_utls no_easytier no_zerotier"
set "RELEASE_VERSION="
for /f "delims=" %%I in ('git describe --tags --always 2^>nul') do set "RELEASE_VERSION=%%I"
if not defined RELEASE_VERSION set "RELEASE_VERSION=dev"
git diff --quiet --ignore-submodules=dirty --no-ext-diff --exit-code -- 2>nul
if errorlevel 1 set "RELEASE_VERSION=%RELEASE_VERSION%-dirty"
git diff --cached --quiet --ignore-submodules=dirty --no-ext-diff --exit-code -- 2>nul
if errorlevel 1 set "RELEASE_VERSION=%RELEASE_VERSION%-dirty"
:: 发布构建必须来自干净工作树：脏树会让版本号与二进制内容不一致（见 release-8c0a80d 事件）。
:: 本地调试可设 ALLOW_DIRTY_BUILD=1 跳过，但产物版本号会带 -dirty，不应发布。
if defined RELEASE_VERSION (
    echo %RELEASE_VERSION% | findstr /c:"-dirty" >nul
    if not errorlevel 1 (
        if not "%ALLOW_DIRTY_BUILD%"=="1" (
            echo [ERROR] 工作树有未提交的改动，拒绝打包发布版本。
            echo         提交或撤销改动后重试；仅本地调试可设 ALLOW_DIRTY_BUILD=1。
            set "DIRTY_REFUSED=1"
            goto :dirty_refused
        )
        echo [WARN] ALLOW_DIRTY_BUILD=1：产物版本号带 -dirty，请勿用于发布。
    )
)
set "BUILD_TIME="
for /f "usebackq delims=" %%I in (`powershell -NoLogo -NoProfile -Command "Get-Date -Format 'yyyy-MM-ddTHH:mm:ssK'"`) do set "BUILD_TIME=%%I"
if not defined BUILD_TIME set "BUILD_TIME=unknown"
set "GIT_COMMIT="
for /f "delims=" %%I in ('git rev-parse --short HEAD 2^>nul') do set "GIT_COMMIT=%%I"
if not defined GIT_COMMIT set "GIT_COMMIT=unknown"
:: 干净树正常路径：跳过中止块，只有上面的拒绝分支才会落到 :dirty_refused
goto :after_dirty_guard

:dirty_refused
echo.
echo [ABORT] 未构建任何产物。
exit /b 1

:after_dirty_guard

:: 检查 Go 是否安装
where go >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Go is not installed or not in PATH
    exit /b 1
)

:: 检查 Node.js 是否安装
where npm >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Node.js/npm is not installed or not in PATH
    exit /b 1
)

:: 清空 build 目录
echo [1/3] Cleaning build directory...
if exist "%BUILD_DIR%" (
    rmdir /s /q "%BUILD_DIR%" 2>nul
)
mkdir "%BUILD_DIR%"
echo       Done.
echo.

:: 构建 Web 前端 (vite 直接输出到 internal/api/dist)
echo [2/3] Building web frontend...
pushd "%WEB_DIR%"
if not exist "node_modules" (
    echo       Installing dependencies...
    if exist "package-lock.json" (
        call npm ci
    ) else (
        call npm install
    )
    if !errorlevel! neq 0 (
        echo [ERROR] npm install failed
        popd
        popd
        exit /b 1
    )
)
echo       Building production bundle...
call npm run build
if !errorlevel! neq 0 (
    echo [ERROR] Web build failed
    popd
    popd
    exit /b 1
)
popd
if not exist "%DIST_DIR%\\index.html" (
    echo [ERROR] Web dist output not found: %DIST_DIR%\index.html
    popd
    exit /b 1
)
echo       Done.
echo.

:: 交叉编译
echo [3/3] Building Windows/Linux...
echo.

set "SUCCESS_COUNT=0"
set "FAIL_COUNT=0"

:: Windows
call :build_target windows amd64 .exe

:: Linux
call :build_target linux amd64

:: UPX 压壳：--lzma 压缩率最高；找不到 upx 就保留未压缩产物，不让构建失败。
set "UPX_EXE="
for /f "delims=" %%I in ('where upx 2^>nul') do if not defined UPX_EXE set "UPX_EXE=%%I"
if not defined UPX_EXE if exist "%USERPROFILE%\bin\upx.exe" set "UPX_EXE=%USERPROFILE%\bin\upx.exe"
if defined UPX_EXE (
    echo.
    echo [UPX] Compressing with --lzma...
    for %%F in ("%BUILD_DIR%\%PROJECT_NAME%_*") do (
        echo       %%~nxF
        "%UPX_EXE%" --lzma -f "%%F" >nul
        if errorlevel 1 echo       [WARN] UPX failed on %%~nxF, kept uncompressed
    )
) else (
    echo.
    echo [UPX] upx not found ^(PATH or %%USERPROFILE%%\bin\upx.exe^), skipped
)

echo ========================================
echo   Build Complete
echo   Success: %SUCCESS_COUNT%  Failed: %FAIL_COUNT%
echo   Output: %BUILD_DIR%\
echo ========================================
echo.

:: 列出生成的文件
echo Generated files:
echo.
for %%F in ("%BUILD_DIR%\*") do (
    echo   %%~nxF
)

if not "!FAIL_COUNT!"=="0" goto :build_failed

endlocal
if not defined NO_PAUSE pause
popd
exit /b 0

:build_failed
echo.
echo [ERROR] One or more build targets failed.
endlocal
if not defined NO_PAUSE pause
popd
exit /b 1

:: 编译函数
:build_target
set "GOOS=%~1"
set "GOARCH=%~2"
set "EXT=%~3"
set "OUTPUT=%BUILD_DIR%\%PROJECT_NAME%_%GOOS%_%GOARCH%%EXT%"

echo       Building %GOOS%/%GOARCH%...

set "CGO_ENABLED=0"
set "LDFLAGS=-s -w -buildid= -X=mcpeserverproxy/internal/logger.Version=!RELEASE_VERSION! -X=mcpeserverproxy/internal/logger.BuildTime=!BUILD_TIME! -X=mcpeserverproxy/internal/logger.GitCommit=!GIT_COMMIT!"
go build -trimpath -tags="%BUILD_TAGS%" -ldflags="!LDFLAGS!" -o "%OUTPUT%" "%MAIN_FILE%"

if %errorlevel% equ 0 (
    echo       [OK] %PROJECT_NAME%_%GOOS%_%GOARCH%%EXT%
    set /a SUCCESS_COUNT+=1
) else (
    echo       [FAIL] %GOOS%/%GOARCH%
    set /a FAIL_COUNT+=1
)
exit /b 0
