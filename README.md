**简体中文** | [English](README.en.md)

# Hawkeye Community

**这是 [Hawkeye Lab](https://hawkeye-leo.github.io/hawkeye/lab/zh/) 的官方开源版本。**  
Windows **游戏安全研究实验室** —— 还原当下最新的游戏外挂技术手段，提供多维度的分析能力。同时拆解当下最新的游戏反作弊技术细节与对抗思路。

对反作弊工程师而言，可以借此分析并推演对抗手段；对外挂作者而言，可以拓展技术思路、提前看清对手的想法 —— 同样大有裨益。

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
![Platform: Windows 10/11 x64](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4)

[下载](https://github.com/hawkeye-Leo/hawkeye-community/releases/latest) · [源码](https://github.com/hawkeye-Leo/hawkeye-community) · [Hawkeye Lab](https://hawkeye-leo.github.io/hawkeye/lab/zh/) · [社区版与 Lab 版](#社区版与-lab-版)

Hawkeye Community 面向**研究与学习**，我们团队会陆续公开目前市面上最新的作弊技术与反作弊技术，并同步到看雪论坛。

**Hawkeye Lab** 是订阅付费版本：它提供一整套自动化检测流程，输出详细的风险报告。同时也是一套非常完善的分析工具。

- 对反作弊工程师而言，它能大幅降低分析成本 —— 面对内核级外挂，多数情况下 5 分钟内就能得出结论。
- 对外挂作者而言，它能让你快速看清自身手法的不足，并促使你去探索更深入的隐藏技术与对抗手段。

## 仅限授权使用

仅可在你拥有、或获得明确授权管理的系统上使用本软件。它是一个研究分析平台，不是绕过工具。未经授权，不得将其用于第三方软件、游戏或生产系统。

## 环境要求

- **操作系统：** Windows 10 或 Windows 11，x64
- **权限：** 以管理员身份运行（需要加载驱动）
- **不支持：** Windows 7 / 8 / 8.1；以及过旧的 Windows 10 版本
- 绝大多数当前安装的 Win10 与 Win11 都可以正常使用。
- 若 Hawkeye 提示 *this Windows build is not supported*（当前 Windows 版本不受支持），请运行 `!support` 并把报告发邮件给我们。

## 下载

可直接运行的版本见 [GitHub Releases](https://github.com/hawkeye-leo/hawkeye-community/releases/latest)。

解压后以管理员身份运行 `Hawkeye.exe`，然后按 **Driver setup（驱动安装）** 流程操作。

## 驱动环境

社区版与 Lab 版都用同一张证书（`CN=Hawkeye Test Certificate`）对 `Hawkeye.exe` 与 `Hawkeye.sys` 做测试签名。驱动没有 WHQL 签名。需开启测试签名模式。

如果驱动加载失败：以管理员身份运行 Hawkeye Community，软件左下方会有驱动加载失败提示，点击并按照引导操作，完毕后重启计算机即可。

若仍然失败，运行 `!support`，并在状态栏打开 **Driver setup**。常见的阻塞项是内存完整性（Memory Integrity / HVCI）、安全启动（Secure Boot）与签名策略。

## 快速上手

驱动就绪后，**`!help` 就是可用的命令清单**。任何命令不带参数运行，即可查看用法。

首屏的 **Getting started** 引导若已关闭，用 `!getting-started` 可重新打开。

## Probe（基于符号的联合查询）

试想一下：你要研究 dwm 进程或内核进程，想从中挖出带关键字的线索 —— `callback`、`protect`、`register`、`has` 之类。`!probe` 或许正是你要的：它能把目标进程中你关注的全部符号摆到你面前，为下一步深入研究铺路。

`!probe` 是主要的研究入口：为某个进程挂接实时符号上下文（内核用 pid `4`），加载符号之后展开分析。

先挂接（`!probe -pid:<pid>`），再做检索。示例：

```text
!probe -find:has,protect -mod:dwmredir
```

`-mod:` 可能会下载 PDB。首次使用时需要等待，速度取决于微软符号服务器。

## ETW 采样

`!etw` 是另一个研究核心。它使用 Windows ETW 的采样配置文件（sampled profile）：在一段较短的窗口内采集线程的指令指针样本。请注意，这是**采样得到的 RIP**，不是线程执行过的每一条指令，也不是栈回溯。需要调用栈时，配合 `-tid:` 使用 `-stack:1`。

先看一次总览：

```text
!etw -all -min:0 -sym:0
```

这条命令是全系统范围，保留低计数命中，并跳过符号解析，因此返回很快。只想看某个进程或某个线程时，使用 `-pid:` / `-tid:`。其余选项不带参数运行 `!etw` 查看。

**目前很多反作弊系统都带有此功能。**

## ETW ThreatIntelligence 采样

ETW-TI 技术原本广泛应用于计算机网络安全领域，例如 EDR 软件。它弥补了内核回调覆盖面不足的遗憾 —— 像远程进程内存分配、远程进程内存权限修改、远程进程内存写入这类高危入侵行为，仅靠回调是很难检测到的。

同样，这项技术也完全可以为**反作弊工程师**所用：外挂修改了游戏的某处内存、在游戏里分配内存准备写入代码、改动内存权限、加载驱动等行为，都能被它捕获。

```text
!etw_ti_ppl     提升鹰眼工具自身权限，以便开启 ETW-TI
!etw_ti_start   开启 ETW-TI
!etw_ti_stop    停止 ETW-TI
```

**游戏反作弊工程师似乎忽视掉了这项技术，但我相信会有越来越多的人重视它。**

## 数字证书验证

**面向反作弊工程师**，命令 `!check_cert`。它可以扫描指定进程的模块（含驱动模块）或指定目录里的模块，并逐一做数字证书校验。

如今市面上纯 DLL 注入的外挂已经越来越少，不过作为快速排查手段，它依然很实用。

## 隐藏窗口检测

**面向反作弊工程师**，命令 `!hidden_windows`。检测使用基于 DisplayAffinity 技术体系的窗口反截屏外挂。

技术细节（看雪论坛）：

- https://bbs.kanxue.com/thread-292893.htm
- https://bbs.kanxue.com/thread-292902.htm

## 超级截屏

**面向反作弊团队和技术爱好者**，命令 `!screensnap`。覆盖隐藏的窗口、隐藏的 Visual。

技术细节（看雪论坛）：

- https://bbs.kanxue.com/thread-292919.htm

## 隐秘通信技术

**面向技术爱好者**，命令 `!commu`。基于 Dxgkrnl 融合表面对象劫持。

技术细节（看雪论坛）：

- https://bbs.kanxue.com/thread-293871.htm

## 代码藏匿技术

**面向反作弊团队和技术爱好者**，命令 `!commu2`。基于内核内存共享技术，一方面可以搭建隐蔽通信信道，更多的可以基于此技术藏匿外挂代码本体。

技术细节（看雪论坛）：

- https://bbs.kanxue.com/thread-293990.htm

## 反调技术（内核态 -> 应用态）

**面向反作弊团队和技术爱好者**，命令 `!draw_test`。外挂常使用此技术做反截屏。

大概思路：

- dwm 进程中的 present 调用链，在内核态的某个环节做 HOOK
- 当上下文属于 dwm 进程时，触发反调机制
- 反调 dwm 进程中的各种 D3D 虚函数并绘制

此方法无视 `!screensnap` 技术。

## 其他命令

`!help` 触发完整清单。

### 辅助

`!getting-started` · `!support` · `!search` · `cls`  
`!enable_testsigning` · `!disable_testsigning`  
`!license` —— 只显示版本信息与官网；社区版不接受 Lab 授权密钥

## 社区版与 Lab 版

本仓库提供的是**社区版（Community）**，授权为 GPL-3.0-or-later。Lab 是建立在同一套控制台与驱动底座之上的另一个版本。

| 能力 | 社区版（本仓库） | Lab |
| --- | :---: | :---: |
| 实时控制台 + 驱动安装 | ✓ | ✓ |
| `!probe`、`!etw`、内存工具 | ✓ | ✓ |
| 高危行为检测命令 | — | ✓ |
| `!analyze`（20 项检查流程） | — | ✓ |
| 带评分的分析报告（PDF / 文本） | — | ✓ |
| Lab 的 `-demo` 预置 | — | ✓ |

Hawkeye Lab 是建立在一系列研究成果之上的效率工具。它把高危行为检测自动化，产出分析报告，并借助行为特征库让整个流程更省力。Lab 包含社区版的全部能力。详见 [Hawkeye Lab](https://hawkeye-leo.github.io/hawkeye/lab/zh/)。

## 分析插件

面向反作弊工程师，根据不同的游戏提供其 PID 和敏感内存地址（如游戏角色血量等外挂必然访问的内存）。Hawkeye Lab 会自动分析游戏内存是否被外挂访问等。

插件是一个 DLL，导出 `HawkHotTargetsQuery` 函数。你需要实现这个函数，并按照约定填入一个游戏进程 ID 和若干敏感地址。

接口约定见 [`hawk_hot_targets.h`](hawk_hot_targets.h)，示例见 [`samples/HawkHotTargets`](samples/HawkHotTargets)（它会打开记事本）。Lab 通过 `!analyze -load` 加载该 DLL。社区版不提供 `!analyze`。

## 从源码构建

需要 Visual Studio 2019（MSVC v142）、Windows Driver Kit，以及 Qt 5.15.2 MSVC 2019 64 位（`C:\Qt\5.15.2\msvc2019_64`）。

```text
Hawkeye\Hawkeye\Hawkeye.sln     Application   Release | x64
HawkDrv\HawkDrv.sln             Driver        Release | x64
samples\HawkUnsignedStub\HawkUnsignedStub.sln
                                Unsigned stub used by !inject_sim
samples\HawkHotTargets\HawkHotTargets.sln
                                Plugin sample: exports HawkHotTargetsQuery
```

- 应用：`Hawkeye\Hawkeye\Hawkeye\x64\Release\Hawkeye.exe`
- 驱动副本：`bin\Hawkeye.sys`（驱动构建成功后生成）

## 第三方组件

本仓库包含以下第三方组件：

- **Qt 5.15** —— LGPL v3，动态链接。Qt 源码见 [qt.io/download-open-source](https://www.qt.io/download-open-source)。
- **bddisasm**（Bitdefender）—— Apache-2.0，以源码形式内置在 [`third_party/bddisasm`](third_party/bddisasm)。许可证与版权声明位于该目录内。

## 支持

邮件联系 [hawkeye18485@gmail.com](mailto:hawkeye18485@gmail.com)。遇到驱动或兼容性问题，请先在控制台运行 `!support`，并附上该输出。

如需报告安全漏洞，请参阅 [`SECURITY.md`](SECURITY.md)（请勿提交公开 issue）。

## 许可证

GPL-3.0-or-later，详见 [`LICENSE`](LICENSE)。本仓库中的应用与内核驱动均按相同条款授权。
