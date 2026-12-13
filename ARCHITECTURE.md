# 运行架构

```mermaid
flowchart LR
    U[管理员浏览器] --> W[Web]
    W --> D[(SQLite WAL)]
    D --> A[Worker]
    A --> P[SRE 模型]
    A -->|申请| R[Reviewer]
    R --> V[审核模型]
    R -->|签名凭证| A
    A -->|凭证| E[Executor]
    E -->|固定 SSH 探测| L[Linux]
    E -->|结构化证据| A
    A --> D
```

四个容器复用同一镜像，按角色分配只读配置、运行目录和密钥。模型端点和主机地址仅在管理员配置时出现。诊断接口只接收主机 ID 与故障文字，模型只能选择枚举场景和动作。

## 一次诊断如何完成

1. Web 在事务中检查管理员会话、目标、两个活动模型和预算，生成随机会话及请求编号。它发布授权视图、执行端主机清单和独立审核配置。文件原子替换，凭据加密，版本不一致立即拒绝。
2. 单个 Worker 在 SQLite 的短事务里领取队列任务。数据库锁不会跨越模型调用。Worker 调用 SRE 服务，严格核对返回身份，拒绝额外参数和重复 JSON 键。只允许固定动作对象或带已知证据编号的报告。
3. Worker 经受限 Unix Socket 发送采集申请。Reviewer 校验 Web 授权、当前步骤、调用身份、目标、预算和场景策略，仅向审核模型发送操作规则与 `incident:action`。拒绝、错误或超时均不能切换模型重试。
4. 审核通过后，Reviewer 复核授权并用 Ed25519 签发最多 15 秒有效的凭证。签名覆盖任务、会话、主机及版本、两种模型身份及版本、步骤、动作、模式与时限。
5. Executor 使用验签公钥和独立的主机清单复核请求，先持久化消费记录，在 DNS 解析后、启动 SSH 前再次核对授权。仅固定命令和数值或枚举结果跨越采集边界。
6. Worker 加密保存对话、审核结果、证据与报告。浏览器轮询本机的会话片段，不会因此重新请求模型。审核和执行分别维护不可重放的步骤记录。

## 策略与故障

| 场景 | 可选动作 |
| --- | --- |
| check | health、cpu、memory、disk、io、oom、services |
| slow | health、cpu、memory、io、oom、services |
| capacity | memory、disk、io、oom |

`check:list` 在旧别名列表的离线回归中单独定义。Web 的主机清单来自管理员配置，模型不能枚举主机或改换目标。旧渠道和代理解析仅供离线兼容测试，运行链路不读取系统 SSH 配置和其他客户端的会话库。

任务状态从 queued 进入 running，最终为 done、denied、failed 或 cancelled。单会话最多一个未结束任务，队列上限为 16。Worker 重启将中断的运行任务标记失败，保留未过期的排队任务。恢复备份会取消所有未完成任务并清空浏览器登录会话。采集器缺少系统能力时记录 unavailable，不以其他主机数据替代。

管理端可以独立发起模型目录查询。Web 直接请求 `GET /models` 并仅返回去重后的模型 ID，不将目录存入任务队列。目录查询不触发推理或 SSH。

诊断只接受非流式 Chat Completions。模型响应上限 128 KiB，内部消息上限 8 KiB，SSH 标准输出上限 256 字节，错误输出上限 2 KiB。进程超时或超限时清理进程组。总时限、签名时限和单步时限同时生效。

## 本地数据

- `db/` 保存控制数据库。Web 与 Worker 使用 SQLite WAL，只支持单机本地磁盘。
- `policy/`、`inventory/`、`reviewcfg/` 分别投递任务授权、目标配置和审核服务配置。只有 Web 有写权限。
- `activity/` 由 Worker 发布当前步骤和心跳。`execbus/` 和 `reviewbus/` 承载本机 Unix Socket 与服务状态。
- `execdb/`、`reviewdb/` 保存独立的重放防护记录。
- `ssh/` 只供执行容器只读挂载。`secrets/` 下的独立密钥按服务授权挂载。`backups/` 由维护命令使用。
