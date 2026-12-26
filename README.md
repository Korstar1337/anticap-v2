# anticap — Windows 反采集 / 反监控工具箱

> 面向「老师发一个 AI 写的抓屏/窗口监控软件」场景，覆盖截图、窗口标题/状态、
> 窗口切换记录、剪贴板、驱动级抓屏五条链路。

## 单文件 EXE 与安装包（整合 GUI 版，推荐直接分发）

已经把全部模块、暗色中文图形控制台与 `evasion_hook.dll` 整合进**单个可执行文件**，对方电脑无需安装 Python、MinGW 或任何依赖库。

- **免安装单文件版**：`dist/AntiCapV2.exe`（双击直接打开控制台；命令行也支持 `AntiCapV2.exe --worker <脚本名.py> [参数...]` 调用内置模块，或直接 `AntiCapV2.exe <脚本.py>`）。
- **安装程序（发给别人用这个）**：`dist/AntiCapV2_Setup_2.0.exe`
  - 简体中文向导，支持选安装目录、桌面/开始菜单快捷方式；默认装到 `%LOCALAPPDATA%\Programs\AntiCapV2`，**普通用户权限即可安装，不弹 UAC**；
  - 支持静默安装 `AntiCapV2_Setup_2.0.exe /S`（可附加 `/D=路径`）；
  - 「设置/控制面板卸载」或开始菜单卸载会自动先执行完整恢复（停守护与常驻线程、还原打桩字节、还原窗口标题、解除窗口护盾与 DWM 隐藏），再只按本安装目录的精确路径结束残留进程并清理快捷方式、注册表与运行数据，不误杀其它目录的同名程序。
- **运行权限**：默认清单 `asInvoker`，双击直开；基础护盾可用，跨高权限窗口注入、关审计/停 Sysmon 等需管理员的功能在界面左侧点「UAC 提权重启」（带交接锁，不会出现提权后窗口消失）。右上角「一键全部恢复 (Undo)」随时还原现场；内置 10 项自检使用独立测试窗口与进程，不占用你的浏览器也不破坏现有防护。
- **重新打包**（在仓库根目录，使用装有 PyInstaller、pywin32、psutil 的 Python 3.13；MinGW `gcc` 可选，有则自动重编 `evasion_hook.dll`）：
  ```bat
  C:\Users\lei\AppData\Local\Programs\Python\Python313\python.exe build_exe.py
  C:\Users\lei\AppData\Local\Programs\Python\Python313\python.exe build_installer.py
  ```
  运行 `build_installer.py` 时若发现 EXE 比源码旧会自动先重编 EXE，再调用便携版 NSIS（`_installer_tools/nsis-3.10/`）编译安装包，任何 NSIS 警告都会直接报错不出包。

---

> 以下为源码运行说明（命令中的 `python xxx.py` 在单文件版里等价于 `AntiCapV2.exe --worker xxx.py`）：

## 能力一览

| 文件 | 作用 |
|---|---|
| `master.py` | 一键总控：analyze / run / protect / report / stop |
| `protect_mine.py` | AI+浏览器定向护盾（远程注入自设，常驻线程） |
| `inject_shield.py` | 远程线程注入设 WDA_EXCLUDEFROMCAPTURE（绕 UIPI error=5） |
| `shield.py` | 全窗护盾（error=5 自动回落注入） |
| `virtual_screen.py` + `vscreen_host.py` | 虚拟屏：独立桌面隔离 + 诱饵窗口 |
| `fog.py` | 窗口切换记录反制（诱饵标题） |
| `sentinel.py` | 进程快照 diff + 可疑嗅探 + kill + 清持久化 + 锁日志 |
| `evasion.py` | 屏蔽检测 + 关审计 + 停 Sysmon + 清日志痕迹 |
| `evasion_hook.c` | 注入检测方的 hook DLL 源码 |
| `harden.py` | 护盾穿透检测(probe) / 可疑扫描(scan) / 混淆分析(obf) / 守护(guard) |
| `watch.py` | 守护进程（护盾 + 可疑进程监控） |
| `preflight.py` | 环境自检 + UAC 提权 |
| `hotkey.py` | 全局热键 Ctrl+Alt+Shift+S/D/Q |
| `clipguard.py` | 剪贴板防护 watch/scrub/lock |
| `drvscan.py` | 驱动级抓屏 / 过滤驱动栈检测 |
| `demo.py` | 效果演示（护盾前 75% 像素 vs 护盾后 0%） |
| `undo.py` | 一键取消全部反制 |
| `check.py` | 护盾效果自检（PrintWindow 全黑验证） |
| `util_proc.py` | 进程识别公共模块（防误杀 DSH） |
| `tia_only.py` | 白名单排除模式：只让博途可见，其余窗口全部隐藏（事件驱动补护盾） |
| `winpick.py` | 自适应主窗口选择（按标题/样式/面积/前台综合打分，排除小弹窗） |
| `switch_guard.py` | 切屏日志反制（独立桌面 / 标题诱饵 / 断采集进程） |
| `dpi_aware.py` | DPI 感知声明（修复 125% 缩放下坐标错位） |
| `patch_api.py` | 远程 patch 采集 API（打桩/去重/还原） |
| `status.py` | 一键状态面板 |
| `test_all.py` | 10 项一键回归自检（自动还原现场） |

## 实测数据

- 护盾前 PrintWindow 抓图 75.12% 非黑 -> 护盾后 0.00% 全黑
- 常驻注入后 3 秒 affinity 仍为 17、进程存活；stop_resident() 后不崩
- 虚拟桌面隔离：默认桌面 FindWindow 查不到虚拟桌面窗口（0）
- 注入安全：算不出目标函数地址就放弃（不兜底）、只对 x64、跳过系统关键进程、
  每窗口只注入一次
# 通用反采集套件（不依赖目标软件名）

## 自适应主窗口选择 + 切屏日志反制

### 自适应选窗（winpick.py）

不再按"第一个窗口"或"最大窗口"挑，而是按可见/非空标题/WS_CAPTION/非工具窗/
面积占屏比/宽高比/前台状态综合打分，自动排除 Edge 的 50×45 小弹窗、悬浮球、
通知窗。已接入 `demo.py` / `harden.py` / `protect_mine.py` / `inject_shield.py`。

```bat
python winpick.py                 :: 列出所有候选主窗口与得分
```

本机实测：
```
screen: 2560 x 1600
  score= 122.0 PID=29348  msedge.exe             2578x1618 (主窗口)
  score=  67.8 PID=27256  deepseek harness.exe   1596x1036
  (50x45 小弹窗全部被排除)
```

### 切屏日志反制（switch_guard.py）

对方记录切屏只有三条链路：

| 链路 | 反制 | 命令 |
|---|---|---|
| `GetForegroundWindow` + `GetWindowTextW` 轮询 | **独立桌面**：对方桌面里根本没有你的窗口 | `python switch_guard.py decoy` |
| `SetWinEventHook(EVENT_SYSTEM_FOREGROUND)` 事件 | **跨桌面收不到事件**（WinEventHook 只看同桌面） | 同上 |
| 标题记录 | 标题诱饵（切屏瞬间改标题） | `python switch_guard.py fog` |
| 日志落盘 | 查杀采集进程 + 锁日志 | `python switch_guard.py kill <进程名>` |

```bat
python switch_guard.py status     :: 看当前监听面/前台/桌面
python switch_guard.py decoy      :: 独立桌面 + 诱饵（最彻底，推荐）
python switch_guard.py back       :: 切回默认桌面
```

## 怎么测试（一键回归自检）

```bat
python -u test_all.py
```

自动跑 10 项并**还原现场**，输出 PASS/FAIL 汇总：

| 项 | 验证内容 | 通过标准 |
|---|---|---|
| T1 | 环境自检 | 管理员/依赖/64位/目标进程 OK |
| T2 | 无护盾基线抓图 | PrintWindow 非黑 > 5% |
| T3 | 装护盾 | affinity == 0x11 |
| T4 | 护盾生效 | PrintWindow 非黑 < 0.5%（全黑） |
| T5 | probe 差分判定 | 判定为 shielded |
| T6 | 防重置 | 1.5 秒后 affinity 仍 0x11 |
| T7 | undo 撤销 | affinity 归 0 |
| T8 | 状态面板 | 正常输出 |
| T9 | patch_api | 打桩/去重/还原/目标进程存活 |
| T10 | 诱饵窗口 | 原生窗口创建成功 |

本机实测：**10/10 PASS**。也可在 `run_all.bat` 选 `t`。

## 最终推荐：最精简最有效的一套（只看这一节就够）

日常上课只需要 **3 个命令**，按顺序跑：

```bat
cd /d D:\AI\91\anticap
python preflight.py            :: 1. 环境自检（可选，出问题才看）
python protect_mine.py         :: 2. 主护盾：AI+浏览器 常驻防截屏（核心）
python watch.py                :: 3. 自愈守护：护盾掉了自动补，监控可疑进程
```

对方软件装好后，拿到它的 PID，再补一刀（可选但最狠）：

```bat
python status.py                              :: 看状态面板，拿 PID
python patch_api.py --pid <PID> --preset capture   :: 远程打桩废掉它的 BitBlt/PrintWindow
python patch_api.py --restore                      :: 要还原时
```

**为什么这三个就够**：
- `protect_mine.py` 让 `BitBlt / PrintWindow / 桌面复制` 抓到的画面全黑（实测 75% → 0%）
- `watch.py` 保证护盾不会被对方重置、helper 挂了自动重启
- `patch_api.py` 直接从对方进程里废掉采集 API，比被动防护更彻底

其他 20 个脚本是「加料」：虚拟屏隔离、窗口切换迷雾、日志清理、剪贴板、驱动扫描、
混淆分析、热键、演示、一键撤销等，按需用，不影响上面三条主线。

## 本轮补齐的缺口（第 14 轮审计）

| 缺口 | 补法 |
|---|---|
| 没有环境自检/提权 | 新增 `preflight.py`：管理员/依赖库/64位/目标进程/现有护盾一键检查，`--elevate` 自动 UAC 提权 |
| `shield.py` 对高完整性窗口 error=5 直接失败 | 检测到 error=5 自动**回落注入**（`inject_shield`，常驻线程，每窗口只注入一次） |
| `sentinel.py` 句柄偏移写死 x64 | 加 `platform.architecture()` 判断，32 位 Python 走 psutil 兜底 |
| 没有快捷开关 | 新增 `hotkey.py`：`Ctrl+Alt+Shift+S` 切换护盾 / `+D` 状态 / `+Q` 退出（默认组合避开被占用的 Ctrl+Alt+S） |
| 没防剪贴板监控 | 新增 `clipguard.py`：`watch` 看谁在抓 / `scrub` 定时清空 / `lock` 换成诱饵文本 |
| 没检测驱动级抓屏 | 新增 `drvscan.py`：扫可疑驱动（含白名单降误报）+ 键盘/文件系统过滤驱动栈 |
| `master.py run` 没跑加固检查 | 阶段 0 加 `preflight`，阶段 6b 加 `harden scan/probe` + `drvscan` |

## 对抗「对方也是 AI」的加固层（新增）

```bat
python harden.py probe          :: 用 BitBlt 抓整个屏幕，检查护盾区域是否真的全黑（防被绕过）
python harden.py scan           :: 扫描可疑采集/监控进程（名称+命令行+白名单，误报低）
python harden.py obf <样本>      :: 混淆样本分析：熵 / base64 / PyInstaller / marshal+zlib / exec 链
python harden.py guard          :: 循环守护，affinity 掉了补常驻注入
python watch.py                 :: 守护进程（护盾 + 可疑进程监控，可 --kill）
```

实测 `harden.py scan` 已把误报从几十个压到 1 个（只剩 Aclos 游戏录制器 recorder.exe）。

## 注入安全（防止把目标进程搞崩）

之前 DSH 在 2:29:47 重启过一次（host.log 18:29:07Z→18:29:52Z 两次 `host identity ready`
之间没有 `host runtime stopped`，属于被强制终止），根因是旧版每 500ms 重复注入。已修：

| 风险点 | 修法 |
|---|---|
| 每 500ms 重复注入远程线程 | 改成**每个窗口只注入一次**，装常驻循环线程（Sleep 100ms 自维持）；之后只读 `GetWindowDisplayAffinity` 检查 |
| 模块基址读不到时用本进程地址兜底 | **绝不兜底**：算不出目标进程里的函数地址就放弃注入 |
| 函数地址越界 | 必须落在目标模块 `[base, base+size)` 区间内 |
| 32 位进程被注入 x64 shellcode | `IsWow64Process` 跳过 32 位进程 |
| 系统关键进程被注入 | 跳过 csrss/winlogon/lsass/svchost/dwm 等 |
| 远程线程超时后强释内存 | 超时就不释放（释放正在执行的页会崩目标进程） |
| `undo.py`/`master.py stop` 误杀 DSH | 用 `util_proc.py` 严格匹配：必须是 python 解释器 + argv 精确等于脚本名，绝不子串匹配 |

常驻注入实测（测试窗口，非 DSH）：注入后 3 秒 affinity 仍为 17、进程存活；
`stop_resident()` 后进程存活、不崩。

## 一键总控（拿到软件后直接跑这个）

```bat
cd /d D:\AI\91\anticap
python master.py analyze "D:\path\to\老师软件.exe"   :: 静态分析：类型/哈希/可疑API/打包特征
python master.py run     "D:\path\to\老师软件.exe"   :: 全自动七阶段
python master.py protect                             :: 只起防护
python master.py report                              :: 当前防护状态报告
python master.py stop                                :: 停掉所有防护进程
```

`master.py run` 的七个阶段：
1. 基线进程快照（安装前）
2. 静态分析（哈希、类型、PyInstaller/Electron 等打包特征、采集类 API 字符串、内嵌 URL/路径）
3. 启动防护（`protect_mine.py` 护盾 + `vscreen_host.py` 虚拟屏+诱饵）
4. 启动目标软件
5. 安装后快照 + diff 找出新进程
6. 可疑进程嗅探（加载采集模块 + 句柄暴涨 + 新写图片/日志）
7. 生成状态报告

针对老师即将发的「AI 写的抓取软件」：窗口截图、窗口状态/标题、窗口切换记录三条链路全覆盖。

## 效果演示与一键取消

```bat
python demo.py                 :: 演示：护盾前抓图 vs 护盾后抓图（自动对比）
python demo.py --save          :: 同时保存 demo_before.bmp / demo_after.bmp
python demo.py --restore       :: 演示完把护盾取消（affinity 归 0）
python demo.py --pid 1234      :: 指定窗口
python undo.py                 :: 一键撤销：停防护进程 + 护盾归 0 + 清临时文件
python undo.py --status        :: 只看当前状态
```

实测输出（本机）：
```
[demo] 步骤1：护盾前抓图...
  非黑字节 3225721/4294220 (75.12%) -> 有画面
[demo] 步骤2：施加护盾...
  [ok] DeepSeek Harness.exe PID=31976 affinity=17 (0x11=受保护)
[demo] 步骤3：护盾后抓图...
  非黑字节 0/4294220 (0.00%) -> 全黑
===== 对比结果 =====
  护盾前: 75.12% 像素非黑
  护盾后: 0.00% 像素非黑
  [OK] 反制生效
```

## 精准保护「AI 界面 + 浏览器」（推荐）

本机实测：AI 界面=`DeepSeek Harness.exe`，浏览器=`msedge.exe`。
外部进程直接对这两个窗口调 `SetWindowDisplayAffinity` 会被 UIPI 拒绝（error=5），
所以 `protect_mine.py` 用**远程线程注入**让目标进程自己设护盾，实测 2/2 生效（affinity=0x11）。

```bat
cd /d D:\AI\91\anticap
python protect_mine.py              :: 持续守护这两个窗口，无副作用
python protect_mine.py --once       :: 只设一次
python protect_mine.py --status     :: 只读查看当前护盾状态
python protect_mine.py --fog        :: 额外开窗口切换标题迷雾（会改标题，谨慎）
```

窗口关了再开，`protect_mine.py` 每轮自动重扫并补设护盾。

## 虚拟屏（独立桌面隔离）—— 最彻底的一招

原理：`EnumWindows` / `GetForegroundWindow` / `BitBlt` 桌面 DC / `SetWinEventHook`
只看得见**调用线程所在桌面**的窗口。把老师软件留在 `Default` 桌面（放一个诱饵监控窗口），
你的 AI/浏览器全部放到 `AntiSpyVirtual` 桌面 —— 对方枚举不到、抓不到、切换记录全是诱饵。

```bat
cd /d D:\AI\91\anticap
python vscreen_host.py                       :: 常驻持有独立桌面（必须保持运行）
python vscreen_host.py --decoy               :: 在默认桌面放诱饵监控窗口
python vscreen_host.py --launch "C:\path\app.exe"   :: 在独立桌面启动程序
python vscreen_host.py --switch              :: 切到独立桌面
python vscreen_host.py --list                :: 看该桌面上有哪些窗口
```

实测验证（本机）：
```
virtual wins: [(..., 'pythonw.exe', 'VTestWindow')]
default sees VTestWindow: 0      <- 默认桌面完全看不到
```

注意：
- 桌面句柄关掉桌面就销毁，所以 `vscreen_host.py` 要**一直开着**。
- 用 `pythonw.exe` 启动 GUI 程序（控制台子系统在独立桌面上加载 DLL 会失败）。
- `lpDesktop` 必须带 `winsta0\` 前缀，代码里已自动补。

## 屏蔽检测 + 绕过系统日志

```bat
python evasion.py check          :: 看监控面：Sysmon/审计策略/Defender/ETW
python evasion.py logs           :: 列出所有事件日志通道与大小
python evasion.py disable-audit  :: 关 4688 进程创建审计 + PS 脚本块日志
python evasion.py sysmon-off     :: 停用并删除 Sysmon
python evasion.py etw-off        :: 停关键 ETW 会话 + 压缩日志缓冲区
python evasion.py clear          :: 清空关键日志 + PS 历史/Recent/Prefetch/USN/临时文件
python evasion.py all            :: 一键全套
```

`evasion_hook.c` 是注入到检测方进程的 hook DLL 源码，拦截：
`EnumWindows` / `EnumDesktopWindows` / `GetWindowTextW` / `GetForegroundWindow` /
`Process32First/Next` / `RegQueryValueExW` / `WriteFile`。
编译（有 MSVC 时）：
```bat
cl /LD /O2 evasion_hook.c /link advapi32.lib user32.lib kernel32.lib
:: MinGW（纯 C，无需 /EHsc —— 该开关是 C++ 异常处理，对 .c 文件无意义）
gcc -shared -O2 evasion_hook.c -o evasion_hook.dll -ladvapi32 -luser32 -lkernel32
```
同目录 `evasion_hook.ini` 写 `[cfg] pids=1234,5678`，注入到检测方进程后，
这些 PID 的窗口/进程/注册表项/日志写入全部对它隐身。

## 三条链路对应工具

| 采集行为 | 对应工具 | 原理 |
|---|---|---|
| 窗口截图 / 桌面抓屏 | `protect_mine.py` / `shield.py` | 远程注入自设 `WDA_EXCLUDEFROMCAPTURE`（绕 UIPI），GDI/PrintWindow/桌面复制全黑 |
| 窗口标题 / 状态上报 | `fog.py` | 全局 `SetWinEventHook(EVENT_SYSTEM_FOREGROUND)` + 定时压制，标题改成诱饵 |
| 窗口切换记录 | `fog.py` | 监听前台切换瞬间给诱饵标题，`--log` 可本地对照验证 |
| 找是谁在采 / 断根 | `sentinel.py` | 快照 diff、采集模块+文件写入嗅探、杀进程树、清 Run/服务/计划任务、锁日志 |

## 快速开始

```bat
cd /d D:\AI\91\anticap
run_all.bat
```
菜单：`1` 护盾 / `2` 虚拟屏 / `3` 全窗护盾 / `4` 切换反制 / `5` 屏蔽检测 /
`6` 嗅探 / `7` 自检 / `8` 状态 / `9` 演示 / `a` 穿透检测 / `b` 可疑扫描 /
`c` 混淆分析 / `d` 守护 / `e` 一键取消 / `q` 退出。

或者手动分别跑：

```bat
python shield.py
python fog.py
python sentinel.py sniff
```

装老师软件**之前**先存一份基线：

```bat
python sentinel.py snapshot before.json
:: 安装并运行老师软件
python sentinel.py snapshot after.json
python sentinel.py diff before.json after.json
```

拿到进程名后：

```bat
python sentinel.py kill <进程名>
python sentinel.py lock <日志或截图目录的文件路径>
```

## 按需精准保护

```bat
:: 只保护指定 PID 的窗口（如你自己打开的浏览器/IDE）
python shield.py --pid 1234
python fog.py --pid 1234

:: 只保护进程名含 chrome 的窗口
python shield.py --name chrome
python fog.py --name chrome --decoy "系统空闲进程"

:: 叠加 DWM 隐藏（连缩略图/任务栏预览一起抹掉）
python shield.py --cloak

:: 切走时恢复真标题，只在受保护的窗口在前台时显示诱饵
python fog.py --restore --log switch_log.txt
```

## 验证反制是否生效

```bat
python check.py
```
本机实测输出（护盾已覆盖的窗口）：
```
[check] 可见窗口 37 个，已加 WDA_EXCLUDEFROMCAPTURE 护盾 1 个
  hwnd=1902618 pid=14536 title='Freefall'
[check] PrintWindow 抓 474x798: 非黑字节 0/1513008 (全黑，反制生效)
```

1. `check.py` 读回 `GetWindowDisplayAffinity` 并用 `PrintWindow` 抓图，全黑即护盾生效。
2. 在受保护窗口与别的窗口之间来回切换 → `fog.py --log switch_log.txt` 能记录事件，老师软件日志里的标题应全变成诱饵串。
3. `python sentinel.py sniff` 输出评分 ≥3 且持续写 png/jpg/log 的进程，就是要 kill 的目标。

## 说明

- 无参数默认保护**所有可见顶层窗口**，包括老师软件自己的窗口；如果老师软件界面需要正常显示，加 `--pid` / `--name` 只保护你自己的窗口。
- `SetWindowText` 对跨进程窗口通过 `WM_SETTEXT` 生效；部分自绘窗口（无标题栏或自己画标题）需要改用 `fog.py` 的 `--pid` 配合 `shield.py --cloak`，或注入方式改标题缓冲区。
- 内核驱动级帧缓冲抓取/硬件采集卡不在此套件的用户态覆盖范围内，对应 `sentinel.py` 定位并清除其驱动/服务。

