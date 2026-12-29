@echo off

setlocal enabledelayedexpansion
setlocal enableextensions

set "CALLER_DIR=%CD%"
set DIR=%~dp0

if not defined OPENSEARCH_HOME goto find_home_start
if not "%OPENSEARCH_HOME:~-1%"=="\" set "OPENSEARCH_HOME=%OPENSEARCH_HOME%\"
goto find_home_done

:find_home_start
set "OPENSEARCH_HOME=%DIR%"
:find_home
if exist "%OPENSEARCH_HOME%lib\opensearch-*.jar" goto find_home_found
for %%I in ("%OPENSEARCH_HOME%.") do set "PARENT=%%~dpI"
if "%PARENT%" == "%OPENSEARCH_HOME%" (
  echo Could not locate OpenSearch home. Set OPENSEARCH_HOME manually. 1>&2
  exit /b 1
)
set "OPENSEARCH_HOME=%PARENT%"
goto find_home
:find_home_found
rem Drop the trailing backslash left by %%~dp: a trailing backslash would escape the
rem closing quote in -Dopensearch.path.home="...\".
set "OPENSEARCH_HOME=%OPENSEARCH_HOME:~0,-1%"
:find_home_done

rem Forward JAVA_OPTS into OPENSEARCH_JAVA_OPTS for backward compatibility
if defined JAVA_OPTS (
    set OPENSEARCH_JAVA_OPTS=%JAVA_OPTS% %OPENSEARCH_JAVA_OPTS%
)
set JAVA_OPTS=

rem Core launcher environment: java lookup and version check, OPENSEARCH_PATH_CONF and,
rem with OPENSEARCH_FIPS_MODE=true, the FIPS JVM options. It changes into OPENSEARCH_HOME;
rem return to the caller's directory so relative -cd/-f/-backup paths resolve as documented.
call "%OPENSEARCH_HOME%\bin\opensearch-env.bat" || exit /b 1
cd /d "%CALLER_DIR%"

rem In FIPS mode core requires a JVM-wide BCFKS or PKCS11 trust store, which opensearch-fips-demo-installer writes into
rem jvm.options. The OpenSearch client asks for the default SSL context and fails without it, so take the
rem -Djavax.net.ssl.* options from jvm.options as the node does. OPENSEARCH_JAVA_OPTS comes later and overrides them.
rem Like bin\opensearch.bat, this splits the parsed options at spaces and does not support "!" in them.
set "TRUST_STORE_OPTS="
if /I not "%OPENSEARCH_FIPS_MODE%"=="true" goto trust_store_opts_done
setlocal
set "OPENSEARCH_JAVA_OPTS="
if not defined OPENSEARCH_TMPDIR set "OPENSEARCH_TMPDIR=%TEMP%"
set "NODE_JVM_OPTIONS="
for /F "usebackq delims=" %%a in (`CALL "%JAVA%" -cp "!OPENSEARCH_CLASSPATH!" "org.opensearch.tools.launchers.JvmOptionsParser" "!OPENSEARCH_PATH_CONF!" ^|^| echo jvm_options_parser_failed`) do set "NODE_JVM_OPTIONS=%%a"
endlocal & set "NODE_JVM_OPTIONS=%NODE_JVM_OPTIONS%"
if "%NODE_JVM_OPTIONS%"=="jvm_options_parser_failed" exit /b 1
:next_jvm_option
if not defined NODE_JVM_OPTIONS goto trust_store_opts_done
set "REMAINING_JVM_OPTIONS=!NODE_JVM_OPTIONS!"
set "NODE_JVM_OPTIONS="
set "JVM_OPTION="
for /F "tokens=1* delims= " %%a in ("!REMAINING_JVM_OPTIONS!") do (
  set "JVM_OPTION=%%a"
  set "NODE_JVM_OPTIONS=%%b"
)
if defined JVM_OPTION if "!JVM_OPTION:~0,16!"=="-Djavax.net.ssl." set "TRUST_STORE_OPTS=!TRUST_STORE_OPTS! !JVM_OPTION!"
goto next_jvm_option
:trust_store_opts_done

"%JAVA%" ^
  -Xms4m -Xmx64m -XX:+UseSerialGC ^
  %TRUST_STORE_OPTS% ^
  %OPENSEARCH_JAVA_OPTS% ^
  -Dopensearch.path.home="%OPENSEARCH_HOME%" ^
  -Dopensearch.path.conf="%OPENSEARCH_PATH_CONF%" ^
  -Dopensearch.distribution.type="%OPENSEARCH_DISTRIBUTION_TYPE%" ^
  -cp "%OPENSEARCH_CLASSPATH%;%OPENSEARCH_HOME%\plugins\opensearch-security\*" ^
  org.opensearch.security.tools.SecurityAdmin ^
  %*

endlocal
endlocal
exit /b %ERRORLEVEL%
