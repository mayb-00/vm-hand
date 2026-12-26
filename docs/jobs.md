# 单次文件往返实验

`file_trial` 只测一件事：主机生成的 4096 字节能否经 COM1 交给另一个来宾进程，在来宾临时文件写入、刷盘、回读和关闭后，再由主机逐块核实。不是读写自选路径或运行第三方程序的接口。文件内容从不执行。成功也不是对不可信来宾的远程证明。

1. 仅限自有、隔离的实验 VM。按 [panel](panel.md) 准备专用串口和**新构建**的只读光盘。不得在挂起时换盘。旧版 R/C 光盘不支持 J。
2. 在本地策略授予 `actions = ["file_trial"]`，启用独立管道及进程摘要检查。使用未提权的来宾账户，从核验过的只读光盘运行 `PANEL.EXE`。选 **J** 允许本会话一个文件作业，不允许取消 Sysprep。R、C 不接收文件。新版助手会拒绝以启用的管理员令牌进入 J。J 会话在来宾侧用 `SetThreadExecutionState` 请求本线程存活时暂缓空闲系统睡眠，正常结束或异常离开时恢复原线程标志。不会阻止显示器节能、锁屏、手动挂起或宿主机睡眠，不更改电源计划。仅通过模拟调用检查了标志及异常清理，真实 Windows 来宾长时间空闲效果尚未验收。
3. `plan(vm="lab", action="file_trial")` 检查状态，随后 `apply(vm="lab", action="file_trial", request_id="roundtrip01")`。务必换成未用过的编号。没有 `verified` 就不要宣称传输成功。操作者移除主机授权并退出助手即可撤销后续访问。

J 会话最多 15 分钟、800 个请求、262144 字节输入。单帧最多 640 个可打印 ASCII 字符加换行。`VJ1` 会话标识、单个作业标识及逐帧随机请求标识只用于关联，不是身份认证。仅在专用的可信主机和来宾之间使用。管道不得向网络开放。协议上限 65536 字节，按 384 字节顺序分块，最后一块可缩短。输入长度、序号、Base64 规范形式和 SHA-256 必须一致。来宾固定启动自身 `--worker-framed` 子进程，不经 shell，不接收参数、路径或环境变量。数据仅走重定向标准流。临时文件只在本地固定盘、非重解析目录创建，独占并在关闭时删除，不提供安全擦除保证。

来宾运行前先消费许可；同一助手仍在时，即使运行响应丢失，协议允许凭原会话和作业标识重新查询回执并读取已验证块，不允许重跑。0.6 起，主机在发送 `begin` 前将绑定本地别名、目标、管道和请求编号的 `.trial` 记录独占写入回执目录并刷盘。收齐后只保存校验一致的测试输出 `.result`（`file_trial` 为 4096 字节，`file_sample` 为样本实际大小）。这些是私有文件，不要上传。`job_result(vm="lab", request_id="roundtrip01")` 优先检查现存结果文件；结果缺失时，仅向同一个仍在运行的来宾会话发送 `receipt` 和 `get`。主机可重新核对整份结果的 SHA-256，工具只返回来源、核验字节数和状态，不暴露数据或内部标识。损坏文件不会被远端数据掩盖。若恢复时已无原来宾会话，不能补做任务。`verified=true` 在这里特指数据吻合，不把原始 `stage=unconfirmed` 改写为已完成，也不会释放 hold。操作不确定时保留 hold，不以新编号重试。取消或撤销无法收回已发送的数据。该实验不提供跨重启恢复。

需要独立双端复核时调用 `job_result(vm="lab", request_id="roundtrip01", cross_check=true)`，或运行 `vm-hand --config <本机策略> job_result lab roundtrip01 --cross-check`。只有本机副本、原会话回传结果都与原试验摘要匹配，且复核前后证据一致，才返回 `source=both`。缺少任一端、会话终止、内容损坏都不会降级为单端成功。该选项不重派作业，也不延长来宾会话。

## 项目工作包

仅用于独占、可信的实验机和非敏感项目。与 J 模式不同，工作包由 VMware Tools 非交互账户会话传递，在来宾 Windows 临时目录保留 ZIP，直到显式回收和清理。来宾重启、临时目录清理或快照恢复可能使其失效。不会自动解压、加载或执行内容。不支持保密数据：宿主和来宾都保存明文副本。不要选择个人目录、凭据目录或仓库根目录，先在独立本地目录准备好允许传入的文件。

1. 操作者运行 `vm-hand --config <配置绝对路径> workspace-stage lab project01 D:\Input\Example`。目录树最多 8 层、512 项、256 个文件，含归档开销最多 16 MiB。只支持安全的 ASCII 名称；拒绝链接、隐藏点文件、设备名、大小写冲突。仅保留文件与相对路径，不复刻 ACL、时间或空目录。该命令只生成外部账本的 `.input.zip` 和 `.workspace`，不接触来宾。独立检查归档和返回的 SHA-256。
2. 只为指定目标允许需要的动作，按[本机凭单](credentials.md)设置代理并启用 `ticket=true`，在同一代理子表内设置 `workspace="project01"` 和 `workspace_hash="<归档的64位小写SHA256>"`。须重新构建助手并固定新摘要。每步用 `guide` 或 `plan` 核对，再由操作者为这一步独立运行 `operator/issue.py`；模型不获得签发权限。以下为固定的一组对应关系，不能换号重发：

| 动作 | 请求编号 | 验证条件 |
|---|---|---|
| `workspace_push` | `project01-push` | 目标不存在，传入后独立回读并核对长度和摘要 |
| `workspace_pull` | `project01-pull` | 传入回执已验证；重新认证并取回到 `.returned.zip`，与原归档逐字节比对 |
| `workspace_clear` | `project01-clear` | 两份回执有效、宿主回收副本无变化、来宾原件摘要仍一致，才删除来宾原件并复核缺席 |

3. `job_result lab project01-pull` 可在关机、撤回策略后核验本地两份归档。`reconcile` 可批量查看三步。工具不返回文件名、路径或内容。任何中断都应保留本地副本、任务编号和现场，先查原回执，不能直接删除或重派。校验和不防同用户本地篡改；核验至删除仍有竞争窗口，不能与其他用户或程序并发修改。

### 另行授权的实验程序

只有需要执行项目时才启用 `workspace_run`。这是实际程序执行权限，不是沙箱。操作者必须审查整个项目（包括依赖项），核实 `.input.zip` 实际内容和摘要后才可授权。使用自有、可信、无需管理员权限的独占短作业。不要把此权限和签发工具交给不受信任的客户。`workspace-stage` 不赋予任何执行权。

- 在归档根目录放 `Experiment.exe`，旁边可以有文件及子目录，不预放 `report.bin`。程序不接收命令行参数，工作目录为本次解包目录。约定 45 秒内以 0 退出，生成 1 字节～1 MiB 的 `report.bin`，不改输入、不留其他文件或进程。
- 先完成 `push` 和 `pull` 并验证。准备当前普通交互桌面，单独允许 `workspace_run`，由操作者为 `project01-run` 签发绑定整个归档摘要的单次凭单。执行不解锁 Windows，不回退到服务令牌。运行器检查环境、归档摘要和展开边界，直接启动固定入口，不通过 Shell。固定入口本身仍拥有来宾账户的权限，不能用于恶意或未审查软件。
- 宿主经两次独立回传比对报告，写入账本的 `.report` 和 `.report-proof`。`job_result lab project01-run` 只返回长度和完成状态，不返回内容。后续 `workspace_clear` 同时要求匹配本地与来宾报告才会删除来宾副本。超时不杀进程、不自动派发或清理；程序和临时目录可能还在，保留现场并核对原回执。
- Windows 独立进程夹具已覆盖真实解包、启动、输入和报告；这不代替交互式虚拟机整链验收。

### 一次提交完整项目

在已正常登录、可独占的实验机上准备一份临时策略，只保留一个别名和 `tools_inventory`、`workspace_push`、`workspace_pull`、`workspace_run`、`workspace_clear` 五项。使用上面的工作包和专用凭单配置。执行 `python -I operator/project.py --config <绝对路径> lab` 预览。独立审查归档内容，确认后使用同一命令追加 `--run-reviewed-sha256 <审查过的完整小写摘要>` 一次。不要仅根据工具提供的摘要决定信任。

控制器在独立 `.project` 记录中先预留意图。首步 `project01-session` 检查进程计数，未见 Explorer 或观察到 LogonUI 时停止；这只是保守前置条件，不表示已解锁。之后每一步分别签发凭单、执行及查回执。`project01-run` 的 `job_result` 通过后才进入清理，完成时复核五份回执和报告。停止标记为账本内的 `lab.project01.stop`，不强制中断已派发的命令。失败后按原编号查询、保护现场，不重启整个流程。控制器不自动关机，也不修改 Windows 登录策略。

### 未登录时的批处理模式

`tools_batch_form` 通过独立一次凭单验证普通令牌、独立桌面、固定文件读写和自建表单，不能控制登录界面。与依赖已登录输入桌面的 `tools_form` 不通用。若有 `failure` 字段，使用原编号 `receipt` 核对；86～94 分别对应环境、权限级别、降权、启动、等待、退出、独立桌面、令牌、项目，132、133 对应文件与表单，134～138 为子进程异常类别，140～157 为表单注册、创建、状态或销毁未确认。保留 hold，不按错误码自动重试。

只有明确准入为批处理的可信项目才可把五项策略中的 `workspace_run` 替换成 `workspace_batch`。二者互斥；使用同一份归档也不能复用另一种模式的凭单或报告。批处理执行编号为 `<工作包编号>-batch`，不同于默认的 `-run`。仍使用 `operator/project.py` 预览和一次批准，首步计数仅作记录。不会因桌面登录失败自动降级。

非交互 Tools 进程在来宾 Windows 中使用 [SAFER_LEVELID_NORMALUSER](https://learn.microsoft.com/windows/win32/api/winsafer/nf-winsafer-safercreatelevel) 降低自身权限，只启动相同身份的固定助手。禁止指定其他进程的令牌，不建账户、不登记计划任务、不更改登录策略。助手再次拒绝 SYSTEM、匿名、启用管理员组的令牌，并核对本次随机创建的非交互窗口站和独立桌面后才解包。工作进程及归档在来宾中使用仅限该用户的新副本，回读核对后在运行期间保持只读句柄。项目进程显式指定同一独立桌面，不切换控制台输入。Tools 父进程的窗口站可能具有交互能力，不能仅用 `Environment.UserInteractive` 判断是否已登录。降低权限不是安全沙箱，程序仍有用户权限，也不代表已进入 Windows 控制台。仅在独占的可销毁实验机使用。超时或崩溃可能遗留文件或运行中的进程，请保留原回执复核，禁止自动重派。

### 一次冷启动实验与结果验收

适用于专用、已关机、没有其他使用者的实验机。在批处理策略中再加 `desktop_start`、`tools_session`、`desktop_shutdown`，配置专用串口和至少 8192 MiB 门槛。工作包编号同时作为实验编号。建立预期结果的独立测试样本，不从待测程序自己的结果生成预期值。

```text
python -I operator/cycle.py --config <策略绝对路径> lab project01 --experiment
python -I operator/cycle.py --config <策略绝对路径> lab project01 --experiment --reviewed-sha256 <已审查的工作包摘要> --expected-report-sha256 <独立预期报告摘要> --run-idle-lab
```

第一行只预检。第二行仅一次：启动并等待当轮 Tools，查看控制台状态与进程计数，传入、回收比对、运行、校验报告，再查控制台、清理、正常关机并核对九份回执。仅当两次检查均未见控制台用户且报告摘要匹配时才继续清理和关机。校验不符时停止并保留现场；不要重新运行同一实验。`job_result` 返回获准项目的报告摘要、长度、退出状态，不返回内容。报告不可包含凭据。`.cycle` 记录用于本地审查；`.stop` 与普通冷启动验收相同。不会自动恢复快照。

### 只保留一份无派发权限的模型策略

包含 `Experiment.exe` 的工作包登记结果中，`requests` 列出交互式项目路径，`cold_requests` 列出冷实验的九个编号。两者是互斥选择，并非依次执行，也不代表授权。

在专机上，本机操作者可使用 `operator/launch.py`。先对只读策略使用 `workspace-stage` 登记已审核包；同一单目标策略中的 `actions=[]`、`experiment="project01"` 和专用管道必须匹配。另备仅本机可读的[操作员 profile](recovery.md)，其中 `baseline` 是**本次实验的当前锚点**，不是后续冷恢复时的保护祖先。两份文件都不能在运行中修改。模型只连接使用无派发动作策略的 MCP，不取得 profile、凭据库、签发程序或本机 Shell。

```text
python -I operator/launch.py --config <模型策略> --profile <本机配置> lab project01 --reviewed-sha256 <工作包摘要> --expected-report-sha256 <独立预期摘要>
```

默认只预检，追加 `--offer-once` 才发出一次 120 秒的邀请。操作者进程在内存中生成并验证最小权限策略，复用九步实验，退出后不留下可 `apply` 的策略。不是长期授权服务，不自动开机；只有邀约期间匹配的 `run_experiment` 才能开始。此入口也接受下文的独立 Windows 测量合同。

### 让模型用一个编号请求已审核的实验

`guide lab experiment` 自动选取策略中的邀请；撤权后可用 `guide lab experiment --request-id project01` 复查原实验。`guide` 从不提交请求。对于使用一次性邀请的实验，可在 Windows 调用 `wait_experiment lab project01 --seconds 30`（MCP 同名，1–120 秒）。它使用账本目录事件，等待操作者结束、停止标记或超时，不轮询虚拟机。`operator_retired` 是观察到结束标记，不代表成功；以 `status=verified` 和实际结果为准。超时只读取已有进度，不能重派；若停止标记已出现，正在执行的动作仍可稍后完成。未使用邀请的独立实验直接用 `experiment_status`。

1. 操作者准备上面的冷实验策略、审查输入、确定预期结果。另给模型一份策略，使用同一目标、别名和回执目录，`actions = []`，仅在该目标添加 `experiment = "project01"`，不包含 broker。不要把两份策略合并。没有 `experiment` 字段就没有模型请求入口。
2. 操作者在完整冷实验批准命令后增加 `--await-request`，这样不会立刻开机。控制器最多 120 秒等待一次精确请求，通过 Windows 目录事件唤醒。超时、操作者退出、目标变化、预检失败均不派发。窗口到期只限制开始接单；执行中的动作不会因窗口到期而强制中断。凭单仍只有操作者在各步骤分别签发。
3. 模型通过 `inventory` 获得唯一工作包编号，`experiment_status(vm, experiment_id)` 查看 `available` 后可调用 `run_experiment(vm, experiment_id)`。请求只写本地一次标记，不启动宿主程序，不包含任何路径、凭据、程序参数或策略。`requested` 不是执行证明。`stop_experiment` 仅请求后续检查点停止，不能撤销已经派发的操作；停止可能保留运行中的 VM。不要因断线再提交。
4. `experiment_status` 也可在撤权后按原编号离线复查 `.cycle`、九份独立回执、输入、回收件和报告。只以 `status=verified` 判定当轮完成。`recorded_final_power` 是历史记录；实时电源用 `inspect`。`incomplete` 不代表控制器仍运行，`next_receipt` 是需要核对的原编号，不是重派指令。`.offer` 和 `.requested` 不具备签发权限，过期或残留标记不可复用。与其余账本一样，仅适用于受信任本机且有适当目录权限的环境。

### 不写 C# 的原生窗口流程

先在可信目录用 `guest/plan.ps1 -Output <新目录>` 构建通用 `Experiment.exe`，再将审核过的独立 Win32 EXE 和 `surface.tsv` 放入该目录。配置文件是无 BOM UTF-8、制表符分隔，末行也要换行，最多 24 行、32 KiB。首行指定程序文件名、小写 SHA-256、唯一窗口类和完整标题；然后按顺序执行原生控件动作。下面以 `SurfaceDemo.exe` 为例，替换摘要占位符：

```text
window	SurfaceDemo.exe	<应用摘要>	SurfaceDemo	Case converter
expect	104	Ready
choose	109	1	Plain
fill	101	Orchid 42
select	102	Uppercase
invoke	103	Convert
expect	104	ORCHID 42
```

`capture` 与 `expect` 一样核验指定静态控件，但还把核验后的标签按出现顺序作为单独一行写入报告，末次 `expect` 仍写一行。无 `capture` 时保持原格式。窗口等待与标签等待预算之和最多 15 秒，动作前校验所有行。`NativeSurface.DescribeControls()` 对已经核验的目标窗口做两次结构采样，按顺序返回索引、父索引、控件 ID、角色、可用和同级重复标记；只含结构，不返回文本和句柄，忽略受支持的密码字段。最多 8 层、128 个节点，变化时拒绝。不能用发现的 ID 作为操作授权。

`choose` 的第三列是零起始索引。每次 `expect` 等待最多一秒，末行必须是 `expect`；正常关闭并核验退出后返回末次实读标签加 LF，UTF-8 无 BOM。宿主仍需独立预测结果摘要，审核整个包，再按 `workspace-stage` 和 `launch.py` 流程执行。不能把当前屏幕、密码框、许可、安全提示或任意软件交给配置盲操作。不是脚本解释器，不解析变量、路径表达式或命令。新程序必须先确认控件语义与退出行为，失败保留现场，不回退键鼠。

### 首次控件探查和复用

先确认来宾中首次启动、默认参数、改名和正常关闭都是安全的。只用来源及摘要已审核、单一可执行文件、无须安装、单进程单窗口、无启动对话框的普通 Win32 应用。程序运行仍可产生副作用；不是沙箱。不要选正在编辑文件的工具、账户界面、已有实例、服务、更新器、需要提权或可能自动连接外部资源的程序。

1. 在宿主运行 `guest/discover.ps1 -Target <已审核EXE> -Sha256 <小写摘要> -Output <新目录>`。脚本只复制、校验和构建，不运行目标。来宾工作包内固定为 `Target.exe`、`approved.sha256`、`Experiment.exe`。按通常方式 `workspace-stage` 后独立审阅归档摘要。
2. 在单次 `launch.py` 邀请上使用 `--interactive --discover-controls`，按需额外选择专属控制台登录。该报告合同替代固定报告摘要和系统测量。来宾仅绑定自己启动的进程，不凭窗口标题搜索整个桌面；要求可用且无其他可见根窗口、无所有者或活动弹窗，类名、标题和窗口实例稳定至少 600 ms。仅在目标仍匹配时正常关闭并要求退出 0。超时或有多个候选时停止，不能假设目标已经退出。
3. 读 `experiment_report.experiment.controls`。这是可见 Win32 子控件的结构，最多 128 项、深度 8；包含先序索引、父索引、带符号的控件 ID、固定词表角色、是否启用、同级 ID 是否重复。根索引为 0。标准密码框子树省略，不输出文字、值或标题。多次样本必须一致。无控件、结构不自洽、摘要改变均不能通过。未知、自绘或无障碍虚拟节点可能缺失；结构不能证明按钮含义，更不代表操作授权。
4. 另建 `guest/plan.ps1 -Interactive -Output <新目录>` 操作包。使用同一已审 `Target.exe`，`surface.tsv` 首行可改为 `projection<TAB>Target.exe<TAB>程序SHA256<TAB>探查报告SHA256`，末列取上一步 `experiment.report_sha256`，不是归档或整份汇总的摘要。重启后重采控件树，必须与之前的 VHC1 结构摘要一致；后续仍须用原有动作的准确标签、角色和后态验证，不能仅凭结构推断语义。仅直接子控件且 ID 唯一、可用、1–65535 时适用。身份或预期不符时不发送兜底点击。

首次陌生应用验收：官方签名的 PuTTY 0.85 x64 独立程序，未配置会话或发起连接，事先未给窗口标题、类名或控件 ID。在真实 Windows 11 登录桌面获得 29 个 Win32 节点，关闭、回收、清理、关机并从原始记录复核。此试验只验证启动、感知和关闭，不证明已理解各按钮含义或已完成连接操作。

### 按公开标签验证一个空输入框

例如向模型说明“用上次探查结果核对 Search 文本框能否接受合成内容，不要提交”。模型可用 `plan_field lab <探查号> Search` 从现有回执、原始归档和树摘要起草 `surface_tsv`。只传应用公开的标签，不传用户名、凭据、文件路径或业务数据。`candidate_pairs` 是可能的标签与编辑框的先序序号，不表示已经识别标签。`match=not_tested` 不能作为操作结果。该工具不接收输入值，只生成 `VMHand-` 开头的固定合成值，绝不派发。

经单独审阅后，在新建的交互式计划包里放入相同摘要的 `Target.exe` 和按 UTF-8 无 BOM 原样保存的 `surface.tsv`，独立登记、授权和验证 `expected_report_sha256`。此计划只能有 `projection` 首行和 `probe-field<TAB>公开标签<TAB>合成值` 一步，不允许再点提交按钮。来宾复核结构，精确匹配唯一可见标准静态标签（按 Windows 规则处理 `&` 助记符），只操作紧跟其后的同级、可用、单行、空白、非密码标准编辑框。填写后立即回读并延时复核控件身份及内容，正常关闭且退出 0 才写 `field-verified` 加 LF。不发送回车或保存命令；应用自身可能即时搜索、保存、联网，必须先确认合成输入和关闭是允许的。动态标签、隐藏兄弟、非标准控件、结构变化都可能导致拒绝。

### 交互式工作包

`guest/surface.ps1 -Output <新目录> -Automation -Interactive` 编译专用真实桌面版。此构建不兼容 `-Fixture` 或私有工作站；仅接受活动控制台 WinSta0/Default，核对工作线程和输入桌面，并在操作中复查。交互项目的上传、回读、执行、清理使用相同的 Tools 交互会话要求，不与服务令牌上传的文件混用。请配套更新本机助手。一次实机试验在已登录桌面上验证了示例表单、UIA 客户区模式、标准流回收和便携归档工具帮助输出；另一次冷邀请验收了登录到正常关机的十步流程。不得以这些结果覆盖其他失败的旧编号。

### 便携 CLI 清单（实验性）

`ToolPlan.cs`、`Outputs.cs` 和 `CommandResult.cs` 编译为同目录的 `Experiment.exe`，配合已审核的单个工具映像和 `tool.tsv`。第一行 `tool<TAB>文件名.exe<TAB>小写 SHA256<TAB>毫秒<TAB>预期退出码`，随后至多 8 行 `arg<TAB>字面量`（如 `--help`，词表见源码），UTF-8 无 BOM 且必须有末尾换行。三个结果槽为退出码、小端字节序的 32 位整数，以及 stdout 和 stderr 原始字节。工具的语义与来源仍需审核，名称和摘要不代表沙箱。

该入口还要求 `TokenElevation=0`。在一次实际的 SAFER 私有工作站调查中，管理员角色未启用，但 `TokenElevation=1`、`TokenElevationType=Default`，不满足该要求。不能仅凭角色检查把此环境当作普通交互用户。组合试验中工具入口拒绝，未取得目标程序输出，不能宣称来宾 CLI 清单通过。

### 可选的 Windows UI Automation 结构探查

`guest/surface.ps1 -Output <新目录> -Automation` 将 `UiaProjection.cs` 编入审核示例。仅在 `NativeSurface.WaitWindow` 已锁定自启进程及窗口后才可调用 `DescribeAutomation()`。独立 MTA 线程绑定同一私有桌面，仅遍历这个根的 ControlView，最多 128 个节点、深度 12，连续两次比对运行时身份和结构。5 秒未完成则放弃本次结果，不强杀提供程序，不交互重试。每行返回从零开始的索引、父索引（根为 -1）、ControlType 数值、可用标记及 Invoke、Value、Toggle、Selection 四种模式可用标记。省略密码子树和无法判断的输入项，不输出标题、文本、账号、句柄和运行时 ID。模式标记不是授权，不调用写入方法。不同提供程序可能不支持非交互站，不把失败当作空窗口。

实测同一来宾窗口的 Win32 枚举有 9 个控件，UIA 只观察到窗口、标题栏及其按钮。两类节点不一一对应。`HasClientPattern` 排除标题栏、菜单栏和禁用控件，只检查至少有一个可用的客户区操作模式；即使通过也不是完整性证明。

### 非视觉操作单独的 Win32 应用

`guest/NativeSurface.cs` 是供已审查项目编译使用的来宾端 C# 接口。它只启动同一受审查目录中的单个指定 EXE，固定其 SHA-256 和进程句柄，要求同一非交互窗口站和独立桌面，不接管既有窗口。`WaitWindow` 核验唯一顶层窗口类和标题；`ControlIds` 列出指定原生类的直接子控件 ID，不返回窗口标题或字段值。`FillEmpty` 仅支持空的非密码、非只读 Edit；`Select` 要求未选中的自动复选框；`Choose(id, expectedIndex, label)` 只处理关闭状态的标准非自绘下拉列表，要求从零开始的索引与 Windows 不区分大小写的完整字符串唯一匹配，重复、已选中或位置变化均拒绝。选择后发送一次选择变化通知并复核；`Invoke` 要求精确 ID、按钮样式和文字；`ReadLabel` / `WaitLabel` 只读指定文本型 Static。`CloseAndVerify` 请求正常关闭并核对退出码；`Dispose` 不强杀。重复 ID、窗口替换、模态遮挡、禁用、控件身份或状态不符时拒绝。只用于操作者已审核的无破坏性语义；不要把许可、删除、密码、安全提示或未保存内容的处理交给此接口。它不是通用 UIA 浏览器。

`powershell -NoProfile -File guest/surface.ps1 -Output <全新目录>` 只编译一个完整示例工作包。审查 `SurfaceDemo.cs` 和 `SurfaceCheck.cs`，使用 `workspace-stage` 打包后走上面的冷启动实验。示例在另一个进程输入 `Orchid 42`，启用大写并执行，回读后正常关闭，报告固定为 ASCII `ORCHID 42` 加一个 LF。`-Fixture` 是独立的非管理员本地自测构建，在临时非输入桌面上测试相同控件及反例，不能作为来宾交付包。

### 已配置原生控制台登录时的交互式冷启动

在 `launch.py` 或 `cycle.py --experiment` 中显式添加 `--interactive`。十步路径由操作者在启动前选择，未提供该参数仍按无人登录的九步路径运行。冷启动后要求 WTS 报告控制台已解锁，来宾端核对本机域和用户名与 Tools 探针账户相符，不输出账户名。还要求 Explorer 存在、LogonUI 缺席，然后使用单独凭单执行一次要求交互环境、普通令牌和 Default 输入桌面的 `tools_trial`。只有通过后才上传，使用 `workspace_run` 而非私有窗口站，结束后再核对控制台。使用本版重新构建的受审查帮助程序；旧版本的 WTS 记录没有同账户证明。不能据此推断历史记录已经通过新版检查。

启动动作不是登录机制；本功能依赖 Windows 或厂商已配置的正常登录。未登录、锁屏、身份不符、桌面尚未就绪都停止，不切换到批处理，不自动输入密码或强制关机；查看原编号 `diagnose` 和 `experiment_status`。不得用主机上的个人桌面验证。交互程序必须适配真实桌面，要求私有站的 `NativeSurface` 不是这一模式的入口。

### 动态环境测量

将 `guest/EnvironmentReport.cs` 用 .NET Framework 64 位编译器编译为独立 `Experiment.exe`，只登记这个经过审核的工作包。对这项测量，在 `operator/cycle.py --experiment` 中显式用 `--windows-environment` **替代** `--expected-report-sha256`。工作包 SHA-256 仍须审核。该选项使用独立的 `windows-environment-v1` 合同，`expected_output_matched` 表示 32 字节 VHE2 结构、范围和实际回收摘要通过，**不是**事先知道可用内存、磁盘或网络。不适用于其他任务。`experiment_status` 返回来宾报告的 NT 构建、进程位数、可见逻辑处理器、物理内存和系统卷容量及可用量、网络接口可用标志；不包含账号、盘符、地址或适配器名称。不测试互联网，不证明发行版本、激活或实际连通性。来宾自报不能作为可信硬件证明。

另可将 `guest/SoftwareSurvey.cs` 与该报告一起用 `/define:SOFTWARE_SURVEY` 编译，返回 52 字节 VHE3。增加的 `software_counts` 是机器级卸载登记（按 64/32 位视图分别统计有显示名的条目）、自动启动 Win32 服务登记与两视图 Run 值计数。没有名称、命令行或地址。不是唯一安装软件数、当前运行状态或安装归因。读取失败不伪造零。独立 Python SDK `vmhand.installation.assess` 核对单一已批准 MSI 的退出码、进程状态、前后登记、版本和二进制验证标志；不运行安装器、不许可重启。

若固定摘要不匹配，`experiment_status` 从原作业再次核验后返回 `review / unexpected_report`，保留报告与来宾现场，不能自动清理或重新派发。邀请已结束但没有完成记录时返回 `review`，而不是继续等待。

### 显式程序、退出码与标准流

单独的报告摘要只证明本地字节未改变。`job_result.exit_code=0` 来自绑定且核验成功的工作包执行回执：来宾包装程序只在 `Experiment.exe` 正常退出 0 后接受报告。它不代表更深层的命令或 GUI 断言一定成功，这些必须在工作包内明确检查并在输出合同中验证。

在审核项目中编译 `guest/CommandResult.cs` 和 `guest/Outputs.cs`，使用 `CommandResult.Run(绝对程序路径, 已审核参数字符串, 等待毫秒数)`。仅用于可信项目中明确选择的系统工具或已核验程序，不是程序白名单或沙箱。不要接收模型命令行、使用解释器拼接命令或传入秘密。直接启动而不使用 Shell，关闭标准输入，同时读取两个原始字节流，各限 512 KiB，超限拒绝而非截断。进程等待上限 30 秒，另有两个读流线程各 1 秒收尾。超时不杀不重试，不保证子进程已退出，仍须检查现场。`result.Collect()` 按退出码（小端 Int32）、stdout、stderr 三个槽位写报告。项目必须独立判断预期退出码和内容，注意封装总长限制及整个作业的 45 秒预算。

### 多文件结果

将 `guest/Outputs.cs` 一同编译进受审核的 `Experiment.exe`，例如 `Outputs.Collect(csvBytes, binaryBytes, new byte[0]);`。在所有工作完成后调用一次，正常退出 0。保持原来的单文件传输和双重校验；不接收来宾指定的宿主路径。宿主独立计算预期 `report.bin`：ASCII `VHO1`、4 字节小端槽位数，随后按顺序为每个槽位写 4 字节小端长度和原始内容。1–32 个槽位、封装后总长最多 1 MiB，可包含空文件。普通报告仍可使用 `job_result`，不能当多文件报告解析。

九步完成后，CLI/MCP `collect_results(vm, experiment_id)` 离线复核整轮与报告，返回从 0 开始的各槽位长度和 SHA-256，不返回内容。操作者可另外运行 `vm-hand --config <策略> export-results lab project01`，独占创建账本中的 `lab.project01.outputs/00.bin` 等并逐一回读。导出只在返回成功后可用，不覆盖已有或部分导出。输出永远视为不受信任的数据，不在宿主执行。

## 传入已登记样本

`file_sample` 复用 J 会话和固定文件工作程序，另行授权。输入只允许操作者选定的非敏感二进制样本（1～65536 字节）；不接收模型指定的路径或内容。使用完全独立的本地目录，把文件命名为 `VMHAND-SAMPLE.bin`。先核验内容并用 `Get-FileHash` 取得 SHA-256，转为小写。在已有的 `[vm.lab]` 内授予 `actions = ["file_sample"]`，另加：

```toml
[vm.lab.sample]
path = 'D:\ApprovedInput\VMHAND-SAMPLE.bin'
sha256 = '<替换为64位小写摘要>'
```

`plan` 和实际发送前都重新读入并验证摘要；发出的是已核对的内存副本，不跟随之后的路径变更。`apply` 使用新编号，`job_result` 仍可按原编号复核。独立 `VJS1` 记录实际长度；从策略移除动作和子表后，保留同一管道及账本即可查旧结果。来宾仅临时写入并回读，不保留可供其他程序打开的文件。宿主 `.result` 是样本的完整明文副本，务必保护。没有真实来宾部署成绩；已通过跨进程 Windows 夹具验证。

实机记录（仅 `file_trial`）：Windows 11 来宾在 VMware Workstation 26H2 上经 COM1、官方 MCP 客户端和独立工作进程完成一次 4096 字节随机数据往返。原连接关闭后，独立 CLI 验证本地副本，另一进程重连来宾，仅用 `receipt`、`get` 再次校验全部结果。之后才将双端检查合并成 `cross_check` 选项，并用跨语言夹具验证。正常断开后重连不等同于在真实来宾执行中途断电或丢失响应；丢回复目前只在受控夹具验证。
