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
!define MUI_WELCOMEPAGE_TEXT "本安装程序将把 AntiCap V2 反采集防护控制台安装到你的电脑。$\r$\n$\r$\n本软件已把全部功能模块与界面整合进单个程序文件，无需安装 Python 或任何运行库。$\r$\n$\r$\n主要功能：定向防截屏护盾、白名单排除模式（只让指定软件被看到）、远程采集 API 打桩、窗口与进程反枚举隐藏、标题迷雾、剪贴板防护、独立桌面隔离以及各类自检工具。$\r$\n$\r$\n默认安装到当前用户目录，安装过程无需管理员权限；运行中的高权限注入/审计功能可在软件内一键 UAC 提权。"

!define MUI_DIRECTORYPAGE_TEXT_TOP "请选择 ${APP_FULL_NAME} 的安装文件夹。默认安装在当前用户目录下，通常不需要修改。"

!define MUI_COMPONENTSPAGE_SMALLDESC
!define MUI_COMPONENTSPAGE_CHECKBOX " "

!define MUI_FINISHPAGE_TITLE "${APP_FULL_NAME} 安装完成"
!define MUI_FINISHPAGE_TEXT "程序已安装完成，可以从桌面快捷方式或开始菜单启动。$\r$\n$\r$\n小提示：默认仅保护普通窗口无需提权；如需注入浏览器等高权限进程或进行驱动/审计操作，请在软件左下角点击「UAC 提权重启」。右上角「一键全部恢复」可随时撤销全部防护。"
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "立即启动 ${APP_FULL_NAME}"

; 安装向导页面
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

; 卸载向导页面
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH

!insertmacro MUI_LANGUAGE "SimpChinese"

Section "主程序（必需）" SecMain
    SectionIn RO
    SetOutPath "$INSTDIR"
    File "dist\AntiCapV2.exe"

    WriteUninstaller "$INSTDIR\Uninstall.exe"

    WriteRegStr HKCU "Software\AntiCapV2" "InstallDir" "$INSTDIR"

    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "DisplayName" "${APP_FULL_NAME}"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "DisplayVersion" "2.0"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "Publisher" "${APP_PUBLISHER}"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "DisplayIcon" "$INSTDIR\${APP_EXE},0"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "UninstallString" '"$INSTDIR\Uninstall.exe"'
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
    WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "EstimatedSize" 14200
    WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "NoModify" 1
    WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2" "NoRepair" 1
SectionEnd

Section "创建桌面快捷方式" SecDesktop
    CreateShortcut "$DESKTOP\AntiCap V2.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
SectionEnd

Section "创建开始菜单快捷方式" SecStartMenu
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
    ; 若程序仍在运行，先结束它（只按安装目录精确匹配进程路径）
    nsExec::ExecToLog 'taskkill /F /IM ${APP_EXE} /FI "PID ne 0"' 
    Sleep 300
    Delete "$INSTDIR\${APP_EXE}"
    Delete "$INSTDIR\Uninstall.exe"
    RMDir "$INSTDIR"

    Delete "$DESKTOP\AntiCap V2.lnk"
    RMDir /r "$SMPROGRAMS\AntiCap V2"

    DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AntiCapV2"
    DeleteRegKey HKCU "Software\AntiCapV2"
SectionEnd
