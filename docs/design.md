# 为什么独立做这一层

模型最容易出现的误操作之一，是上次启动的响应丢失，便再次尝试启动，或把读取失败当成“已经关机”。这里优先处理动作边界、可复核结果和可恢复性，而不是把所有 VMware 命令直接映射成模型工具。

## 上游与复用

| 项目 | 采用或参考的能力 | 边界 |
|---|---|---|
| [Model Context Protocol Python SDK](https://github.com/modelcontextprotocol/python-sdk) | 直接依赖官方 stdio 实现、类型化工具、结构化结果与客户端 | 不自定义协议或网络监听 |
| [Vagrant VMware Desktop](https://github.com/hashicorp/vagrant-vmware-desktop) | 虚拟机生命周期和环境提供者设计 | 不要求用户重建为 Vagrant 管理的来宾 |
| [Packer VMware](https://github.com/vmware/packer-plugin-vmware) | Workstation 命令适配与构建流程 | 制作镜像和操作既有虚拟机是不同任务 |
| [ZacharyZcR/vmware-mcp](https://github.com/ZacharyZcR/vmware-mcp) | 对比 vmrun、vmcli 和 REST 能力 | 不假定不同通道共用认证 |
| [havu0/vmware-mcp](https://github.com/havu0/vmware-mcp) | 对比凭据来源与原生参数传递边界 | 不通过模型参数或命令行传递密码 |
| [omichelbraga/vmware-mcp](https://github.com/omichelbraga/vmware-mcp) | 对照加密环境下的接口限制 | 上游说明不替代本机验证 |

除官方 SDK 外，上表为调研来源，不打包第三方实现、VMware 二进制文件或真实环境配置。

## 下一步按什么顺序扩展

1. 先用隔离样机验证真实读写闭环，分别报告每个后端、Workstation 版本和认证条件。特别核对加密实例的管理窗口与 CLI 并不一定共享解锁状态。
2. 增加范围受限的来宾作业和结果文件交接。优先支持登记好的任务、固定输入输出和独立回执，不默认授予模型任意命令执行或任意主机路径访问。
3. 将快照恢复视为独立的高影响能力。需要目标快照身份、来宾清空前的结果回收、独立授权、状态冲突保护和恢复后核验；不能把创建快照的许可延伸为回滚或删除许可。
4. 验证宿主锁屏、最小化、中断、重新连接和版本变化；明确记录不能无人值守的步骤。
