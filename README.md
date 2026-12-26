# VM Hand · 虚拟机交互接口

给大模型使用的本机 VMware Workstation 接口。把 **“哪个虚拟机、现在能做什么、上一次做完了吗”** 变成结构化工具调用，不需要把宿主机命令行、密码或虚拟机目录交给模型。

**从实验目标开始**：模型可用 `pursue_goal` 领取与用户原话、程序包、输出和执行环境绑定的一次性邀请，断线后用 `follow_goal` 继续查原任务。详见[从一句话到交付](docs/jobs.md)。自然语言不等于执行权限，尚未审核的任务不能直接运行。

独立项目，不依赖其他桌面应用。面向 Windows 11 x64 + VMware Workstation Pro；Python 3.11+，采用官方 Python MCP SDK，以 stdio 通信。CLI 和 MCP 共用策略、状态判定与回执。

> **开发已暂停，当前版本为 `1.0.0.dev57`，不是正式 1.0。** 默认只读。尚未通过[完整自主实验验收](docs/acceptance.md)。界面地图描述的是已记录的投影，不是实时控制权；视觉验证仅覆盖受审公开样机的客户区绘制，不能证明画面完整或任意软件可操作。请勿把它当作恶意软件沙箱。遇到结果未确认的请求，请保留原始回执并检查实际状态，不要重复派发。

建议让模型先调用 `guide` 获取下一步。支持[无截图正常关机](docs/desktop.md)、[随机数据或已登记样本往返及结果复核](docs/jobs.md)、[快照谱系复核](docs/recovery.md)。能列出加密虚拟机不代表能读取快照或登录来宾。认证失败不是空列表，也不会触发强制断电。

已在专属 Windows 11 来宾上验证[一次邀请冷启动并登录](docs/desktop.md)：从无人登录开始，经 Workstation 控制台提交一次专用账户密码，确认匹配账户解锁、Explorer 和普通权限输入桌面，再运行 Win32 + UIA 工作包，回收、清理、正常关机。仅限明确接受宿主可审计 HID 参数风险的独立实验账户；不改变 Windows 登录策略。可在不知道窗口标题、类名和控件 ID 的情况下，对已审核的独立 Win32 程序做[首次控件探查](docs/jobs.md)，再用结构摘要约束下一轮操作。

## 从源码构建 Windows 操作包

在受信任的干净仓库中，用普通用户执行 `python -I operator/bundle.py D:\Output\vm-hand.zip`，输出目录须已存在，文件须不存在。构建会运行本仓库的 PowerShell 构建脚本及本地合成测试，并可能通过 pip 下载构建依赖。不启动虚拟机。请独立保留输出的 SHA-256，使用同版本源码执行 `python -I operator/bundle.py D:\Output\vm-hand.zip --verify <摘要>` 后再解压。完整性检查不是发行者签名。

包内有 Python wheel、可选的本机助手和来宾光盘、操作者脚本及文档。不含 Python 解释器、第三方依赖、VMware、真实配置、账本或凭据。使用包时把下文的 `pip install .` 换成 `pip install <wheel的绝对路径>`。助手与光盘需按相应文档单独部署，不自动替换已授权工具。

## 一次配置

以下为 PowerShell 示例，使用普通用户。先将仓库放到可信本地目录，将路径换成自己的。配置和回执放在只有操作者可写、独立于虚拟机及其快照的目录。不要在共享目录或来宾可写的位置运行。

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
$hand = (Resolve-Path .\.venv\Scripts\vm-hand.exe).Path
$cfg = 'D:\LabControl\policy.toml'
New-Item -ItemType Directory -Path 'D:\LabControl'
& $hand --config $cfg init --workstation 'D:\Apps\Workstation' --vmx 'D:\Labs\Disposable\Example.vmx'
& $hand --config $cfg probe lab
```

`init` 仅本地命令可用，核验 `vmware.exe` 和 `vmrun.exe` 的 Authenticode 发布者及文件哈希，新建配置与空回执目录，不覆盖已有文件。不会启动虚拟机。只读示例见 [examples/lab.toml](examples/lab.toml)。更新 Workstation 后先重新核实签名及摘要，保留已有回执目录，不要通过更换目录绕开未决操作。

可选：在 Windows x64 上运行 `& $hand --config $cfg provider-check`，只用短时独立进程核验厂商库签名并连接本地 Workstation VIX 提供程序。不会打开或枚举虚拟机，不接受凭据，也不作为 MCP 工具。`local_host_only` 只证明能建立宿主连接，不等于解锁加密虚拟机、取得快照权限或登录来宾。

独立的 [Windows 本机凭据实验工具](docs/credentials.md) 可在操作者确认后为指定 VMX 单独加密保存 VMware 加密密码，用于本地只读电源查询。它不属于 MCP，没有取回明文的接口，也不收集邮箱密码或 PIN。

需要无人值守的单次冷启动、非交互文件核验、正常关机，可使用[操作者闭环](docs/operations.md)。这与开放任意命令或给模型签发凭据的权限不同。

`tools_session` 用于区分当前控制台没有用户、已锁定、已解锁或无法判断，并独立报告 Tools 探针令牌。`tools_inventory` 通过独立单次凭单查询来宾的配置资源和进程计数。凭据不离开宿主工具。`receipt` 可以在关机后复查当时的结构化观测。

要在多次调用间保留真实项目文件，可使用[项目工作包](docs/jobs.md#项目工作包)。通过独立的 `workspace_push`、`workspace_pull`、`workspace_clear` 传入、回收和清理归档；文件操作无需登录交互桌面。另行授权的 `workspace_run` 可在已登录的普通交互环境中执行经审核归档内的 `Experiment.exe`，取回报告并独立校验。无需使用已登录桌面时，另有 `workspace_batch`：以同一来宾身份降低权限，显式使用新建的独立桌面。可先单独授权 `tools_batch_form` 检查该路径。批处理不解锁 Windows，也不是交互任务的自动降级。执行不是文件传输的一部分。需要一次完成桌面线索检查、部署、回收、运行、报告验证和清理时，可用 `operator/project.py`，默认仅预检。

从已关机的实验机开始，可使用 `operator/cycle.py --experiment` 走完整的九步流程，验证独立预期结果后才清理和关机。需要操作另一个 Win32 进程时，参见[非视觉应用示例](docs/jobs.md#非视觉操作单独的-win32-应用)。

已审核的命令行程序可通过 `guest/CommandResult.cs` 回收退出码和两路原始输出。`collect_results` 离线核对多个产物，`export-results` 仅供本机操作者导出。需要恢复环境时，先校验所有成果，再由单独授权的 `operator/finish.py` 保留新救援节点并回到锚点，详见[恢复边界](docs/recovery.md)。恢复后若工作站只显示空白主窗口，`desktop_open` 可单独选择关机目标，不会请求开机。

`experiment_report lab project01`（MCP 同名）可在关机和撤权后根据原编号重新核对工作包、九步批处理或十步交互回执、报告与已记录的冷恢复。`recovery.status=not_recorded` 表示未见此实验单独的恢复记录，并不代表失败或已恢复。`held` 是查询时的目标占用状态，`review_required` 也受它影响。`summary_sha256` 是去除 `ok` 和摘要字段后按键排序、无空格 ASCII JSON 的校验值，不是签名，也不是当前电源、桌面或磁盘状态证明。

模型只需工作包编号：`experiment_status` 看是否开放，`run_experiment` 提交一次，断开后用同一编号复查，必要时 `stop_experiment` 请求协作停止。运行入口仅在[明确分离的双策略](docs/jobs.md#让模型用一个编号请求已审核的实验)下开放，模型不持有签发权限。

## 接入模型

在支持本地 MCP stdio 的客户端添加以下服务。不同客户端外层配置名可能不同，均使用绝对路径。不要填写密码、令牌或真实账号。

```json
{
  "mcpServers": {
    "vm-hand": {
      "command": "D:/vm-hand/.venv/Scripts/vm-hand.exe",
      "args": ["--config", "D:/LabControl/policy.toml", "serve"]
    }
  }
}
```

可以先对模型说：**“检查 lab 是否正在运行，说明哪些操作受限，不要启动它。”**

`guide(vm="lab", goal="running")` 区分已运行、冷启动、恢复挂起和权限不足。`next_call` 至多包含一个只读工具及参数，不会建议直接写入。目标可选 `experiment`、`desktop_open`、`running`、`off`、`suspended`、`panel`、`file_trial`、`file_sample`、`tools_trial`、`tools_window`、`tools_transfer`、`tools_form`、`tools_batch_form`、`tools_session`、`tools_inventory`、`workspace_push`、`workspace_pull`、`workspace_run`、`workspace_batch`、`workspace_clear`、`link_up`、`link_down` 或 `checkpoint`。网卡目标还会说明反向操作是否获准（`reverse_allowed`），并不自动执行。多项操作后可用 `reconcile(vm="lab", request_ids=["example01", "example02"])` 一次核查原始回执，不接触来宾。断线时指定 `goal="recover"` 和原 `request_id`，不换号。对于电源目标，`status=observed` 只描述电源，不代表工作环境就绪。对于实验目标，请继续读取报告，单独判断结果及恢复状态。

```powershell
& $hand --config $cfg guide lab running
& $hand --config $cfg guide lab recover --request-id boot-demo-0001
```

| 工具 | 输入 | 结果 |
|---|---|---|
| `memory_margin` | `vm, controller_mib?, seconds?` | 只读采样 0～120 秒。`below_floor` 统计低于门槛的次数，`below_budget` 另计尚未加载的控制器预算。例如可用 8193、门槛 8192、预算 512 MiB，余量为 −511 MiB。不能代替启动前的新窗口 |
| `inventory` | 无 | 只列操作者授权的别名和动作，不扫描宿主机目录 |
| `guide` | `vm, goal, request_id?` | 按目标给出下一步只读调用或阻塞原因，不派发动作 |
| `inspect` | `vm` | 电源、磁盘锁、宿主可用内存、人工复核标记 |
| `probe` | `vm` | 一次返回快照访问能力、本地快照关系、Tools 证据和每个动作的下一步 |
| `wait` | `vm, goal, seconds` | 轮询 `running`、`off` 或 `suspended`，不发送电源动作 |
| `plan` | `vm, action` | 读当前条件，确认动作是否允许，不保留执行权 |
| `receipt` | `vm, request_id` | 查之前的动作及阶段，断连后先用这个 |
| `baseline_check` | `vm, node` | 核对操作者已登记的快照及其祖先的元数据，不创建或恢复快照 |
| `restore_review` | `vm, anchor, safety` | 只核对两个已验证的关机快照请求编号及其父子关系 |
| `reconcile` | `vm, request_ids` | 离线复核最多 64 份回执，不自动解除 hold |
| `experiment_status` | `vm, experiment_id` | 实验邀请、进度、实测环境或结果校验状态 |
| `run_experiment` | `vm, experiment_id` | 仅在邀请策略中提供，向已在等待的操作者发出一次启动请求 |
| `wait_experiment` | `vm, experiment_id, seconds?` | 等待原邀请结束或停止，超时返回已有证据，不重新派发 |
| `stop_experiment` | `vm, experiment_id` | 仅在邀请策略中提供，请求合作停止，不强制结束进程 |
| `diagnose` | `vm, experiment_id` | 仅查原证据，区分停止、未确认、会话、结果不符和控制器中断，不自动重试 |
| `experiment_report` | `vm, experiment_id` | 复核完整实验与冷恢复的独立证据，返回脱敏摘要 |
| `pursue_goal` | `vm, experiment_id, goal` | 仅在邀请策略中提供，按已绑定的公开目标原文领取一次任务；不解析或执行文本命令 |
| `deliver_goal` | `vm, experiment_id, goal, probe_id?, expected_marker?` | 默认只确认已批准的输出合同；表单业务验收另传预期标记摘要（不监视传 `-`），可关联恢复后的独立抽查 |
| `follow_goal` | `vm, experiment_id, goal` | 断线重连、进度、异常和完成后取回完整报告；不重复派发 |
| `installation_result` | `vm, experiment_id` | 只读核对[受限 MSI 安装与卸载试验](docs/jobs.md)的退出、产品证据及登记变化；不派发安装或清理 |
| `plan_form` | `vm, target_sha256, input_label, action_label, result_label, initial, watch?, marker_sha256?` | 从公开标签生成 UTF-16 长度试验用例、独立预期、变化范围和异常策略，不执行 |
| `plan_study` | `vm, study_id, goal, operation, label, target_sha256` | 模型把一项目标解释为受限操作，生成可审核的探查、验证两段计划，不申请或签发 |
| `study_result` | `plan_study` 的参数及 `approval_sha256` | 按原始目标交叉核对两段实验证据和最终断言，不评价整盘恢复 |
| `verify_adaptation` | `vm, experiment_id, goal, source_goal, contract_sha256` | 核对预登记、原目标探查、派生计划与后续合成输入回读 |
| `verify_restoration` | `vm, experiment_id, probe_id` | 只读关联原实验的冷恢复和后续独立登录抽查，不能据此断言整盘一致 |
| `form_result` | `vm, experiment_id` | 重新核对六次测量、登记变化和可选的文件摘要 |
| `plan_checkbox` | `vm, experiment_id, label` | 从已核验 UIA 结构和公开名称起草唯一复选框关闭→开启→关闭验证；不执行、不写文件 |
| `plan_field` | `vm, experiment_id, label` | 从已核验的控件探查和公开字段标签起草一次合成输入验证；不执行、不写文件、不返回来宾文字 |
| `collect_results` | `vm, experiment_id` | 验证多产物并按槽位返回字节数和摘要，不返回内容 |
| `job_result` | `vm, request_id, cross_check?` | 离线验证工作包和报告；串口文件作业可额外交叉核对来宾结果，不重跑、不解除暂停 |
| `apply` | `vm, action, request_id` | 只在策略允许至少一种动作时注册；每个请求最多派发一次 |
| `guest_status` | `vm` | 只用于新版来宾 S 会话：取得会话计时、控制台输入桌面和网络可用性标志；CLI `--window` 额外执行 900 秒双端计时检查 |
| `guest_ping` | `vm, transport_only?` | 无需密码。默认检查已开启的 R/C/J 会话，`transport_only=true` 仅连接并核验宿主串口端点，不发送数据。不要在 U 登记或其他作业期间占用管道 |
| `guest_panel` | `vm` | 可选的来宾内 Sysprep 窗口核验，不截屏，不回传窗口文字 |

配置了[受限本机代理](docs/credentials.md)的操作者可以单独允许 `tools_transfer`：无需交互登录，在 VMware Tools 账户会话验证 4096 字节合成文件往返、完整性和清理。另一个独立动作是 `tools_trial`。它需要本机逐次确认或受托操作者预先签发的单次凭单、已登录的来宾交互环境和当前基线，只能运行内置的 4096 字节文件测试。不是任意程序接口，也不能解锁 Windows。`tools_form` 单独授权并逐次本地确认或使用专用凭单，在来宾私有桌面非视觉操作自建测试窗（选择回读、执行、核验结果）。只验证固定流程，不控制其他窗口。另行允许的 `tools_window` 将固定任务与串口 900 秒双端观察关联，不继承短作业权限。

`probe.network` 仅报告 VMX 中显式配置的网卡槽位、模式和开机连接设置；不读取来宾网络、不连接外网，不返回 MAC、IP 或网络名。`configuration_only` 不是实时在线状态，`unspecified` 不是断网。即使所有网卡都是 NAT，也不能据此证明与宿主或局域网隔离。配置缺损或读取时发生变化时返回 `unverified`。

`probe.power_history` 最多检查当前及连续三个轮转日志各自末尾 512 KiB，按从旧到新的顺序列出每段最后八个固定事件类别，不输出原文或时间。`sleep_s1`、`wake_s1` 表示出现相应电源标记，并不证明睡眠原因；`guest_request` 不等于关机。日志变动、缺失和截断会影响证据，任何历史标记均不授予操作权限。

例如 `probe` 返回 `power=off, snapshots=authentication_required, tools=not_running`，表示关机、官方命令需要认证、未运行，不能推断没有快照。此时若 `catalog` 同时显示 `status=metadata_only, count=1`，表示本地元数据和文件清单吻合，不代表可以恢复、内容完好或认证已通过。`actions` 按动作给出阻塞原因或 `plan_first`，不代表执行成功。`log_hint=handshake_seen` 仅代表日志内出现过连接序列，不证明用户登录、当前响应或应用就绪。

## 明确授权后才执行

仅适用于可丢弃、无其他人在用的实验虚拟机。操作者在本地 TOML 的相应 `[vm.lab]` 下设置动作白名单，例如 `actions = ["start", "shutdown"]`，然后重启 MCP 服务。授权是持续的，不是逐次弹窗确认。**先验证关机路径，再允许无人值守启动。** `gui_start = true` 在启动时改用 Workstation 主程序的 `-x`，可能将窗口带到前台；不能保证消除口令提示，无法替代加密认证。`resume` 与 `start` 分别授权，后者不能用于挂起恢复。`resume` 仅接受独立目录、唯一同名配对的 `.vmss` 和 `.vmem`、对应的 VMX 记录。复核 120 秒可用内存窗口及文件身份后才调用与开机相同的厂商入口。不会读取内存文件内容。并发外部操作仍可能造成竞争，需独占实验窗口；`verified` 只证明观察到运行状态，不证明进程或工作任务延续。关机、挂起和创建快照仍使用 `vmrun`；`cancel_sysprep` 和 `file_trial` 使用来宾专用串口。

```powershell
& $hand --config $cfg plan lab start
& $hand --config $cfg apply lab start boot-demo-0001
& $hand --config $cfg receipt lab boot-demo-0001
```

- `start` 只接受关机状态。检查至少 120 秒可用内存，每个样本都要达到该机门槛，默认 8192 MiB。建议客户端超时至少 300 秒。
- `link_down` 和 `link_up` 单独授权，分别断开、连接唯一的 NAT 虚拟网卡。仅在专用空闲实验环境使用，先核对恢复权限。`plan` 会打开并收起 Workstation 菜单，不切换连接；`apply` 仅在方向匹配时操作并重新打开菜单核对反向命令。当前只支持已验证的英文三设备菜单布局。不修改宿主网络或启动连接设置，不证明互联网可达。
- `desktop_start` 单独授权，仅用于已打开且处于前台的目标 Workstation 英文窗口；检查冷关机、独占环境、120 秒内存窗口及“Start Up Guest”菜单身份，不会自动作为另一启动方式的失败重试。
- `shutdown`、`suspend` 只接受运行中、Tools 报告可用的实例，限定 `soft`。挂起后当前版本不自动恢复。
- `checkpoint` 只接受关机状态，快照名固定为 `vmhand-<request_id>`，核对完整名称集合净增一项。不会删除或回滚任何快照。
- `cancel_sysprep` 是独立的[非视觉交互实验](docs/panel.md)。要求操作者指定的本地虚拟串口、来宾内可见且限时的会话、一次性许可及主机策略，默认不可用。
- `request_id` 是单次意图的稳定标识：8–48 个小写字母、数字、连字符或下划线，以字母开头。网络异常或客户端超时后**不要换号重发**。不要在标识中放个人信息。
- 新回执的 `scope=bound` 将别名、配置的 VMX 路径、动作和请求编号绑定，能发现误复制或误改名；旧回执标为 `scope=legacy`，不升级、不重放。摘要并非签名，不能代替目录访问控制，也不能识别在同一路径替换的虚拟机。
- 只有 `stage=verified` 表示观测到了预期后态。`unconfirmed` 可能已经实际执行；`held=true` 阻止继续写入。详见 [故障与边界](docs/operations.md)。

## 验证范围

使用官方 MCP 客户端进行独立进程协议测试，合成后端覆盖并发、故障、策略撤销和快照集合变化。在 Windows Workstation 26H2 和专用 Windows 11 来宾上，已验证以下两类工作环境。

**控制台无人登录**：通过来宾认证，在降权工作进程和私有非交互窗口站运行审核包。真实实验覆盖系统文件比较、筛选、独立归档工具压缩与解压、动态环境测量，以及独立 Win32 示例程序的非视觉操作。七轮冷实验各有九份回执，其中一轮仅用声明式步骤文件驱动独立 Win32 示例程序，不需要为该流程编写 C#；每轮开始和结束分别采到 `no_user`，不是持续会话监控。已验证 MCP 断开后离线取报告、二进制标准流和多产物回读。一次归档实验后保留新救援分支、回到锚点，再单独选择目标并开机完成后续任务。部署包在独立安装环境跑通了单次邀约和控件实验。这些任务不要求控制台登录，不等于会自动登录，也不能替代依赖 Explorer、商店应用或交互式确认的测试。

**已有桌面与基础设施**：使用串口和官方 MCP 客户端在已获许可的英文 Windows 11 审核桌面取消 Sysprep 后，独立进程回读窗口缺席，三轮断开重连后仍一致。没有使用截图、键鼠模拟或传递密码。这不是任意 GUI 或跨登录自动控制的证明。另有一次 S1 挂起恢复及正常关机，随后用本包独立的 MCP 客户端连续完成三轮冷启动、Tools 连接观察、串口服务端核验和正常关机。六项请求全部独立查回执，关机后检查无磁盘锁。随后在完成初始化的真实来宾中验证了一次 4096 字节合成文件往返，并在断开后独立重连核验原结果。随后在正式账户环境实测固定交互作业、连续 900 秒双端计时、三轮加密冷启动与非交互文件往返再正常关机。独立操作员工具创建关机锚点、救援子节点并回到锚点，核对保留的快照文件，另行开机和验证文件往返。MCP 断开虚拟 NAT 网卡后，独立 Tools 文件验证成功，再经 MCP 恢复原连接。以上不是自动解锁桌面、长期稳定性、任意文件传输或通用安装器操作的证明。加密配置变化后曾有 GUI 启动失败，必须独立核查，不自动转用另一启动路径。CI 不需要 VMware，不启动真实来宾。

```powershell
.\.venv\Scripts\python.exe -I -m unittest discover -s tests -v
```

模型没有任意宿主 Shell、通用文件系统、直接取密或快照回退接口。Tools 认证本身不能解锁 Windows。专属控制台登录只能由已审核的一次性本机邀请启动，不接受模型传入的账户或按键。冷恢复只由单独授权的本机操作者执行。后续工作和已有工具比较见 [设计记录](docs/design.md)。
