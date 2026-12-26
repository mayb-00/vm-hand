# 用 Workstation 原生菜单正常关机

`desktop_shutdown` 是一条单独授权的交互式路径，不是 `shutdown` 失败时的自动重试。只在独占的、可丢弃的实验机上使用。先确认没有用户在使用、没有未保存的工作和待回收结果。不要将这项权限用于工作虚拟机。确认框被禁用时，选择菜单项本身可能立即发起正常关机，缺少确认回执会按不确定处理。

要求：Windows x64，英文 Workstation（实测 26H2），活动桌面未锁，窗口未遮挡，目标是唯一运行的虚拟机，当前标签标题精确对应 VMX 文件名。必须预先配置并固定 VMware 程序摘要、[专用串口](panel.md)及相关进程摘要。管道用于确认服务端身份，不会写入串口数据，不要求运行来宾助手。不得同时进行串口作业。需要 Tools 日志连接线索，但日志不是实时在线证明。

1. 操作者在相应本地配置中只允许 `actions = ["desktop_shutdown"]`，由同桌面的客户端调用 `plan`。只读预检不会打开菜单。
2. `apply(vm="lab", action="desktop_shutdown", request_id="softtest01")`。使用新的、唯一的请求编号。开始后不要切换标签或操作桌面。
3. 核对 `receipt` 的 `stage` 和 `held`，再以 `inspect` 检查电源。撤下临时权限。若不确定，先人工核对现场，不再派发或改用强制断电。

实现用 MSAA 读取 `VM` 菜单项的角色、状态和实时矩形，通过 `accHitTest` 复核同一子项，再核验命中窗口和客户区边界。仅支持逐显示器感知的工具栏；坐标换算期间借用其 DPI 上下文，随后恢复调用线程的原值，失败时不派发。只向目标工具栏发送局部消息，再向该进程的原生菜单发送方向及选定消息。复核 Power 菜单层级、选中项、文字、启用状态以及 `Shut Down Guest` 与 `Power Off` 的不同命令标识。确认框检查所属窗口、目标名、正常关机语义和按钮集合，不改变重复提示选项。最后核对电源、磁盘锁和本轮日志的来宾关机及退出顺序。不使用截图、OCR、固定屏幕坐标或全局键鼠。窗口消息仍有最后一次检查到执行之间的竞争，因此它不能用于多用户、锁屏或不可信交互桌面。

## 限定窗口取帧和固定按键（本机操作者）

仅适用于单目标、只读、已登记串口和基线、唯一运行中的目标 VM、Workstation 英文版在前台的 Windows x64 环境。安装 `console` 可选依赖后，使用 `python -I operator/display.py --config <只读配置> --baseline <编号> <别名> --output <新建的私有绝对路径.png>`。检查窗口父链、当前视图、跨进程的 `MKSEmbedded` 子窗口及 VMX 程序摘要，双读边界和九点命中，限定取这个窗口。PNG 检查尺寸、CRC、压缩流、过滤器及结束位置，移除允许的附属块。**像素可能含敏感内容**，本地保护，不能当作脱敏图片上传。不截取宿主全屏，不回退到宿主键鼠。

原生菜单 `Send Ctrl+Alt+Del` 与真正的 Windows 登录是两回事。实验机实际验证了原生命令和加密 VM 的 `vmcli MKS sendKeyEvent`；本机版本的 HID 数值为 `(usage << 16) | 7`，不带 usage page 的调用即使退出 0 也观察不到效果。VMware 加密认证由独立隐藏控制台中的 `VMHand.Mks.exe` 完成，仅支持打印型 ASCII 的既有 VMware 密码；只在独占进程、隐藏窗口、精确厂商提示、输入队列空、关闭回显时提交。不是来宾账户密码。默认不允许把口令变成逐键参数；只有下面显式选择的专属实验模式允许这样的风险。

可选的单次固定键测试把 `--output` 换成 `--key space|sample-6|backspace`，还必须指定 `--request-id`、`--before` 和 `--after` 两份不同的已审核完整 PNG 摘要、`--helper-sha256`（同目录 Mks 助手）、`--cli-sha256`（已签名 vmcli）及 `--vault`。只用于已核实为该动作准备的隔离实验页；动态画面、光标或时间变化可能拒绝。此工具不能输入任意文本、提交口令或开启自动登录。`.display` 独占记录，凭单一次有效，原账本 hold 与普通动作互斥。非预期帧、超时或认证未确认保留现场，不重试。原生按键实测使用单独的本地观察器核对密码框区域；整帧合同另有模拟测试，不冒充实机通过。

## A：专属实验机的一次性 Windows 登录

仅适用于**独立、可丢弃、从不复用凭据的来宾账户**。每次发键均由厂商 vmcli 针对指定 VMX 完成。虽然日志、模型及脚本不接收 Windows 明文密码，**宿主进程命令行记录中的 HID 编码可还原来宾密码**。这与 VMware 加密密码的隐藏控制台输入不同。不得用于共享主机、敏感环境、含其他账户或可复用密码的机器。没有自动登录设置、凭据提供程序或注册表改动，不支持 PIN、生物识别、多账户切换、解锁已有会话或重复尝试。

在 `operator/launch.py` 的一次性邀请上同时增加 `--interactive --dedicated-console <私有校准文件> --accept-auditable-hid-profile-sha256 <文件摘要>`。不加 `--offer-once` 只预检。仅 `--interactive` 仍要求已通过其他途径建立桌面，不代表同意发键。使用与本版匹配的助手、`console` 依赖及默认美式键盘布局，确认 Caps Lock 关闭，无其他操作者。当前版针对固定外观英文 Win11，密码限定 1–24 个可打印 ASCII 字符。不要把配置或参考画面提交到仓库。

校准文件为不超过 4096 字节的 UTF-8 TOML，仅有以下顶层字段：`vm` 别名、`layout="en-US"`、`width` 和 `height`（嵌入式 VMX 画面像素）、`helper`（VMHand.Mks.exe 绝对路径）、`helper_sha256`、`cli_sha256`（签名 vmcli.exe），以及三组私有 PNG 绝对路径和小写 SHA-256：`clock` / `clock_sha256`、`empty` / `empty_sha256`、`masked` / `masked_sha256`。时钟参考为原图等比缩入 300×200 后做 2 像素半径高斯模糊；另两张来自同一目标登录框，分别是空占位和单枚合成数字掩码，裁剪左上角为画面中心向左 175、向下 33，大小 350×61。只在授权的本地校准界面生成，禁止保存实际口令输入过程。图像比对用于识别控件，不证明账户身份。

启动后独立核对 `-seat` 无用户与 `-logon` 的 Explorer=0、LogonUI=1，验证时钟并发原生安全注意命令，核对空框、每步掩码和进程窗口后才允许提交。`-signin.display` 的 submitted 只证明发出，不代表登录成功。之后仍须通过常规十步流程中的匹配账户 WTS、Explorer、真实输入桌面、普通权限令牌和工作包运行前后核验。`experiment_report.console_login` 仅在额外证据一致时给出 `observed_transition`。既有解锁桌面没有该证据时为 `not_recorded`。在实机上已验证无人登录到解锁的完整冷流程；UIA 桌面示例通过不代表所有应用均兼容。

## 冷启动前台就绪检查

`desktop_readiness(vm)` 只检查冷态、内存与当前 Workstation 目标窗口及工具栏，不选中窗口、不模拟输入、不申请操作权限。`foreground_preflight=true` 只代表这一次预检；实际启动仍须完整重新采样和核验。非目标前台返回 `operator_select_target` 时，等待操作者在 Workstation 里选择该虚拟机后再做预检，不反复抢焦点，不把新预检当作旧请求的重试许可。Windows 的 [前台窗口](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getforegroundwindow) 在切换时可能为空，[设置前台](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-setforegroundwindow) 即便符合列出的条件也可能被系统拒绝。

## 区分冷启动与挂起恢复

`python -I operator/console.py --config <只读策略> --baseline <当前节点> lab` 仅核对专用运行环境。仅在实验空闲、无其他控制器、前台为目标英文 Workstation 窗口时，另加 `--open-settings` 可引导本机操作者进入厂商的 Options → Autologin 页。它在该页停止，不触碰启用、禁用、账户、密码或确认控件，也不通过 MCP 暴露。`configured` 仅反映该页当前提供的操作，不证明实际登录。若条件不符，检查原窗口，不重试或发送通用按键。持久自动登录可能改变凭据保存和控制台访问边界，不应由实验请求隐含授权。

`desktop_open` 用于冷恢复后 Workstation 回到无目标的前台主窗口时，仅向已核验的程序传入登记的 VMX，不带任何电源参数。使用独立授权和完整的 120 秒内存门槛；只接受无运行 VM、无挂起、单窗口、无菜单和对话框的状态。目标标题、原窗口和关机状态必须重新确认。这不证明已经解密，也不代表 Windows 登录。任何提示或前台切换均停下核查，不输入密码，不自动重开；启动另需授权和新内存窗口。

桌面打开与冷启动默认至少 8192 MiB。仅对独占、已审核的单目标 4096 MiB 实验机，操作者可在临时目标配置中同时指定 `dedicated_4g = true` 和 `min_free_mib = 7680`。VMX 中必须恰有一个匹配的内存字段；只有 `desktop_open`、`desktop_start` 能使用此特例，不允许混入普通启动、恢复动作。每次仍须连续 120 秒达标，运行中保留 3072 MiB 保护。若出现卡顿或心跳异常，停止后续派发并恢复默认策略。不要把特例复制到其他目标。

`desktop_start` 只接受关机状态。`desktop_resume` 是单独授权的已挂起恢复路径，不会回退到命令行或冷启动。必须配置至少 8192 MiB 内存门槛，每次重新采样 120 秒。恢复前比较 VMX、唯一配对的 VMSS 与 VMEM 的文件身份、大小及时间，并检查挂起引用，不读取内存内容。只有选中 `Resume Guest`，且 `Resume`、`Power Off` 和固件启动项的身份与可用状态均符合挂起菜单时才派发。恢复后 `running` 只表示电源状态，不是 Windows 已登录的证据。若需要控制台状态，请单独授权 `tools_session`。

一次实机记录：无人操作时观察到 S1 挂起；独立 `resume` 经新内存门槛后恢复，日志出现 VMSS、从 S1 恢复及 Tools 连接线索。再经此菜单路径发起正常关机；回执 verified、进程退出、无磁盘锁、无挂起文件、关机标记正常。这个样本不证明具体休眠策略或长期可靠性。
