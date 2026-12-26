; AntiCap V2 NSIS 安装脚本（简体中文向导，支持静默安装 /S 和指定目录 /D=...）
Unicode true
!define MUI_ICON "anticap.ico"
!define MUI_UNICON "anticap.ico"
!define MUI_HEADERICON "anticap.ico"
!define MUI_WELCOMEFINISHPAGE_BITMAP "wizard_banner.bmp"
!include "MUI2.nsh"

!define APP_NAME "AntiCap V2"
!define APP_FULL_NAME "AntiCap V2 反采集防护"
!define APP_VERSION "2.0.0.0"
!define APP_EXE "AntiCapV2.exe"
!define APP_PUBLISHER "Korstar1337"
!ifndef APP_EST_SIZE_KB
    !define APP_EST_SIZE_KB 14200
!endif

Name "${APP_FULL_NAME}"
OutFile "dist\AntiCapV2_Setup_2.0.exe"
InstallDir "$LOCALAPPDATA\Programs\AntiCapV2"
InstallDirRegKey HKCU "Software\AntiCapV2" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma
SetDatablockOptimize on

Icon "anticap.ico"
UninstallIcon "anticap.ico"

ManifestDPIAware true
VIProductVersion "${APP_VERSION}"
VIFileVersion "${APP_VERSION}"
VIAddVersionKey "ProductName" "${APP_FULL_NAME}"
VIAddVersionKey "FileDescription" "${APP_FULL_NAME} 安装程序"
VIAddVersionKey "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey "LegalCopyright" "Copyright (c) Korstar1337"
VIAddVersionKey "FileVersion" "${APP_VERSION}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"

!define MUI_ABORTWARNING
!define MUI_ABORTWARNING_TEXT "确定要退出 ${APP_FULL_NAME} 的安装吗？"

!define MUI_WELCOMEPAGE_TITLE "欢迎使用 AntiCap V2 安装向导"
!define MUI_WELCOMEPAGE_TEXT "本安装程序将把 AntiCap V2 反采集防护控制台安装到你的电脑。$\r$\n$\r$\n本软件已把全部功能模块与界面整合进单个程序文件，无需安装 Python 或任何运行库。$\r$\n$\r$\n主要功能：定向防截屏护盾、白名单排除模式、远程采集 API 打桩、Hook 反枚举与日志拦截、标题迷雾、剪贴板防护、独立桌面隔离以及自检工具。$\r$\n$\r$\n默认安装到当前用户目录，安装过程无需管理员权限；高权限注入与审计功能可在软件内点击「UAC 提权重启」。"

!define MUI_DIRECTORYPAGE_TEXT_TOP "请选择 ${APP_FULL_NAME} 的安装文件夹。默认安装在当前用户目录下，通常不需要修改。"

!define MUI_COMPONENTSPAGE_SMALLDESC
!define MUI_COMPONENTSPAGE_CHECKBOX " "

!define MUI_FINISHPAGE_TITLE "${APP_FULL_NAME} 安装完成"
!define MUI_FINISHPAGE_TEXT "程序已安装完成，可以从桌面快捷方式或开始菜单启动。$\r$\n$\r$\n小提示：基础护盾对普通窗口无需提权；如需注入浏览器等高权限进程或管理审计/日志，请点击软件左侧「UAC 提权重启」。右上角「一键全部恢复」可随时撤销全部防护并恢复原窗口标题。"
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "立即启动 ${APP_FULL_NAME}"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH

!insertmacro MUI_LANGUAGE "SimpChinese"

; 把纯 ASCII 辅助 PowerShell 脚本写入 $PLUGINSDIR（本 NSIS FileWrite 输出单字节字符，切勿加 UTF-16 BOM，否则 PS 按双字节误读成乱码）。
; 脚本只匹配 ExecutablePath 精确等于本安装目录 AntiCapV2.exe 的进程，绝不误杀其它目录下的同名进程。
!macro WriteCleanupPs1
    InitPluginsDir
    FileOpen $R0 "$PLUGINSDIR\ac_cleanup.ps1" w
    FileWrite $R0 'param([string]$$Mode = "uninstall", [string]$$InstallDir = "")$\r$\n'
    FileWrite $R0 '$$ErrorActionPreference = "SilentlyContinue"$\r$\n'
    FileWrite $R0 '$$targetExe = Join-Path $$InstallDir "AntiCapV2.exe"$\r$\n'
    FileWrite $R0 'function Get-OwnProcs {$\r$\n'
    FileWrite $R0 '    Get-CimInstance Win32_Process | Where-Object { $$_.Name -ieq "AntiCapV2.exe" -and $$_.ExecutablePath -and ($$_.ExecutablePath -ieq $$targetExe) }$\r$\n'
    FileWrite $R0 '}$\r$\n'
    FileWrite $R0 'if ($$Mode -eq "install") {$\r$\n'
    FileWrite $R0 '    foreach ($$p in @(Get-OwnProcs)) { Stop-Process -Id $$p.ProcessId -Force }$\r$\n'
    FileWrite $R0 '    $$deadline = (Get-Date).AddSeconds(8)$\r$\n'
    FileWrite $R0 '    while ((Get-Date) -lt $$deadline) { if (@(Get-OwnProcs).Count -eq 0) { break }; Start-Sleep -Milliseconds 200 }$\r$\n'
    FileWrite $R0 '    Start-Sleep -Milliseconds 300$\r$\n'
    FileWrite $R0 '    exit 0$\r$\n'
    FileWrite $R0 '}$\r$\n'
    FileWrite $R0 'if (Test-Path -LiteralPath $$targetExe) {$\r$\n'
    FileWrite $R0 '    try {$\r$\n'
    FileWrite $R0 '        $$u = Start-Process -FilePath $$targetExe -ArgumentList "--worker","undo.py" -PassThru -WindowStyle Hidden$\r$\n'
    FileWrite $R0 '        if ($$u -and -not $$u.WaitForExit(90000)) { Stop-Process -Id $$u.Id -Force }$\r$\n'
    FileWrite $R0 '    } catch {}$\r$\n'
    FileWrite $R0 '}$\r$\n'
    FileWrite $R0 'foreach ($$p in @(Get-OwnProcs)) { Stop-Process -Id $$p.ProcessId -Force }$\r$\n'
    FileWrite $R0 '$$deadline = (Get-Date).AddSeconds(10)$\r$\n'
    FileWrite $R0 'while ((Get-Date) -lt $$deadline) { if (@(Get-OwnProcs).Count -eq 0) { break }; Start-Sleep -Milliseconds 200 }$\r$\n'
    FileWrite $R0 '$$dataDir = Join-Path $$env:LOCALAPPDATA "AntiCapV2"$\r$\n'
    FileWrite $R0 'if (Test-Path -LiteralPath $$dataDir) {$\r$\n'
    FileWrite $R0 '    Get-ChildItem -LiteralPath $$dataDir -File | ForEach-Object { Remove-Item -LiteralPath $$_.FullName -Force }$\r$\n'
    FileWrite $R0 '    $$logDir = Join-Path $$dataDir "logs"$\r$\n'
    FileWrite $R0 '    if (Test-Path -LiteralPath $$logDir) { Remove-Item -LiteralPath $$logDir -Recurse -Force }$\r$\n'
    FileWrite $R0 '    Remove-Item -LiteralPath $$dataDir -Force$\r$\n'
    FileWrite $R0 '}$\r$\n'
    FileWrite $R0 'exit 0$\r$\n'
    FileClose $R0
!macroend

Section "主程序（必需）" SecMain
    SectionIn RO
    SetShellVarContext current
    SetOutPath "$INSTDIR"
    !insertmacro WriteCleanupPs1
    nsExec::ExecToLog 'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "$PLUGINSDIR\ac_cleanup.ps1" -Mode install -InstallDir "$INSTDIR"'
    File "dist\AntiCapV2.exe"

    WriteUninstaller "$INSTDIR\Uninstall.exe"

    WriteRegStr HKCU "Software\AntiCapV2" "InstallDir" "$INSTDIR"

    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "DisplayName" "${APP_FULL_NAME}"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "DisplayVersion" "2.0.0.0"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "Publisher" "${APP_PUBLISHER}"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "DisplayIcon" "$INSTDIR\${APP_EXE},0"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "UninstallString" '"$INSTDIR\Uninstall.exe"'
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
    WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "EstimatedSize" "${APP_EST_SIZE_KB}"
    WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "NoModify" 1
    WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "NoRepair" 1
SectionEnd

Section "创建桌面快捷方式" SecDesktop
    SetShellVarContext current
    CreateShortcut "$DESKTOP\AntiCap V2.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
SectionEnd

Section "创建开始菜单快捷方式" SecStartMenu
    SetShellVarContext current
    CreateDirectory "$SMPROGRAMS\AntiCap V2"
    CreateShortcut "$SMPROGRAMS\AntiCap V2\AntiCap V2.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
    CreateShortcut "$SMPROGRAMS\AntiCap V2\卸载 AntiCap V2.lnk" "$INSTDIR\Uninstall.exe" "" "$INSTDIR\Uninstall.exe" 0
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
    !insertmacro MUI_DESCRIPTION_TEXT ${SecMain} "安装 AntiCap V2 单文件主程序（必需组件，包含全部功能模块与界面）"
    !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "在桌面放置 AntiCap V2 快捷方式，方便双击启动"
    !insertmacro MUI_DESCRIPTION_TEXT ${SecStartMenu} "在开始菜单中添加 AntiCap V2 文件夹及卸载快捷方式"
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
    SetShellVarContext current
    !insertmacro WriteCleanupPs1
    ; 先完整撤销现场再结束本安装目录的进程并清理运行数据（卸载器自我删除用标准 Delete "$INSTDIR\Uninstall.exe"）
    nsExec::ExecToLog 'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "$PLUGINSDIR\ac_cleanup.ps1" -Mode uninstall -InstallDir "$INSTDIR"'
    Sleep 400

    Delete "$INSTDIR\${APP_EXE}"
    Delete "$INSTDIR\Uninstall.exe"
    ; 仅当目录已空时删除，避免用户自定义安装到含其它文件的目录时被误删
    RMDir "$INSTDIR"

    Delete "$DESKTOP\AntiCap V2.lnk"
    RMDir /r "$SMPROGRAMS\AntiCap V2"

    DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2"
    DeleteRegKey HKCU "Software\AntiCapV2"
SectionEnd
