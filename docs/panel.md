# 无截图交互：仅取消来宾中的 Sysprep 对话框

这是 0.2 的可选实验。仅限有权限的隔离 Windows 11 x64 VMware 来宾。程序**不启动 Sysprep**，不修改安装阶段，不选择关机选项或 Generalize，不处理许可、登录、UAC 和其他窗口。取消对话框不等于完成 Windows 初始化。没有可核验目标时不要为了实验主动启动系统准备工具。

## 部署条件

1. 使用可回滚、无个人资料的专用来宾。保持网络、剪贴板、拖放和目录共享的隔离策略。不要在生产镜像或共享桌面上部署。保留恢复点和现有配置，不手工改写加密 VMX。宿主只运行一台目标来宾。
2. 在可信主机从仓库运行 `powershell.exe -NoProfile -File guest/build.ps1 -Output D:\LabBuild\panel01 -Disc`。需要 Windows .NET Framework 4.x 编译器和 IMAPI2FS。使用全新目录。`Checks.exe` 是宿主合成夹具，不给来宾；只读 `VMHAND.ISO` 只有本次构建的 `PANEL.EXE`，不含自动运行、凭据或系统镜像。不要关闭安全检查来运行不可信代码。
3. 对新实验配置，用 README 的 `init` 加 `--with-panel`，会额外核验 VMware VMX 进程文件，并分配一个只供该机使用的管道名，不更改虚拟机。已有策略请由操作者核验 `x64/vmware-vmx.exe` 的发布者并在 `[hashes]` 增加 `vmx` 摘要，在 `[vm.lab]` 加 `pipe = "<32 个随机小写十六进制字符>"`。不得改变原回执目录。管道名是路由标识，不是认证密钥。
4. 经操作者确认，**关机状态**下为来宾增加第一个虚拟串口（COM1），连接到本机命名管道 `\\.\pipe\vmhand-<pipe>`，VMware 端为 Server，另一端为 Application；开机连接。不要选择物理串口、网络串口或其他虚拟机。只在受保护的本地单用户实验环境使用，核对本机管道访问控制，不要放宽 ACL 或向网络开放管道。用虚拟光驱挂载上述只读 ISO。启动后核对实际配置。不同版本设置项可能不同，若找不到则停止，不要以修改安全策略替代。
5. 在来宾交互桌面启动光盘内的 `PANEL.EXE`，先看核验结果。`R` 仅观察；`C` 允许本次会话**最多一次**经过身份复核的取消。任意其他键退出。关闭窗口即停止；不注册服务、不写启动项。会话最多 15 分钟、64 个请求或 16384 个输入字节。主机默认没有取消权限，须由操作者在该别名的 `actions` 中明确加入 `"cancel_sysprep"`，重启 MCP 服务使授权生效。

## 调用

```powershell
& $hand --config $cfg guest_panel lab
& $hand --config $cfg plan lab cancel_sysprep
& $hand --config $cfg apply lab cancel_sysprep panel-check-01
& $hand --config $cfg receipt lab panel-check-01
```

只有 `window=cancel-available` 且 `guest_permits_cancel=true` 才值得继续。`absent` 不等同于已成功取消。宿主检查 VMware 服务端路径、发布者固定摘要、单一运行目标、VMX 串口配置和一次性请求；来宾复核同一会话内唯一的系统路径进程、签名、创建时刻、窗口归属、对话框结构、按钮 ID 和文字，仅发 `BM_CLICK`。目标变化、未响应或重新出现就保留未确认结果。不尝试 Enter、OK 或强制结束。只识别本版支持的英文控件，不认识的布局直接拒绝。

命令仅有 `ping`、`inspect`、一次性 `cancel` 和该次 `receipt`。每条响应绑定随机请求号，取消票据在 90 秒后过期，新的检查使旧票据失效。票据不提供给模型。管道没有密码、通用指令或文件传输功能。请求号不是身份认证，来宾回执不是远程证明；同机恶意用户或被攻陷的来宾不在本版信任模型内。物理串口、未知管道服务端和非专用宿主不受支持。

## 验收边界和撤销

已经在独立 Windows 测试桌面验证自有按钮，验证 Python 与 C# 协议、重复请求、失效票据、真实本机管道分片和错误服务端拒绝。Workstation 26H2 实机在 GUI 选择 Server 时可能省略 `serial0.pipe.endPoint`。允许此字段缺省，但明确的 Client 仍然拒绝。首次连接及两次断开重连均核对了实际的 VMware 管道服务端，未发送帧。随后一次独立实测中，用户在来宾启动助手并选择 `C`，主机收到 `cancel-available`，MCP `apply` 取得 `verified`。另一个本机进程重新打开通道，核对到 `absent` 且不再允许取消。再进行三轮 ping、断开、单独进程重连，每次均为 `absent`。此实验未测试主机锁屏、其他语言、来宾重新登录或后台常驻。 模型不能自行增加串口、选择其他目标或放宽匹配。读写中断后先核验，不能重放。撤销时停用 MCP 服务，退出短时来宾程序，在来宾正常关机后移除本轮添加的串口、恢复原光驱并从主机策略撤销 `pipe` 和该动作，保留历史回执。
