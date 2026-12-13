# AIOpsGuard

**一台 Linux 主机，一个问题，一份能追溯到采集证据的诊断报告。**

OpsGuard 是单机部署的中文 AI 运维诊断平台。SRE 模型根据问题选择固定指标，独立审核模型逐次判断是否允许采集。审核通过后，执行器使用 SSH 直连被管主机。管理员可以在同一会话继续追问、查看每一步审核和导出 Markdown 报告。

![诊断报告和独立审核时间线，使用模拟数据](docs/screens/diagnosis.png)

[公钥安装向导](docs/screens/enrollment.png) · [供应商与模型选择](docs/screens/provider-picker.png) · [模型配置预览](docs/screens/models.png) · [移动端暗色预览](docs/screens/mobile.png) · [使用手册](docs/USER_GUIDE.md) · [部署与恢复](DEPLOYMENT.md) · [架构](ARCHITECTURE.md) · [安全边界](SECURITY.md)

## 快速启动

准备 Linux、Docker Engine 和 Docker Compose 插件。首次构建需访问镜像和软件包仓库。在源码根目录运行以下命令。

```sh
./opsctl init
./opsctl up
./opsctl status
```

初始化会创建本地密钥、迁移数据库并交互式创建管理员。没有预设密码。四个容器健康后，用同机浏览器访问 [控制台](http://127.0.0.1:8080)。远程使用请先阅读 [访问控制](DEPLOYMENT.md#访问控制)。

1. **添加主机**时填写 IP 和已有的 SSH 用户名，点“生成安装命令”。在可以登录目标机的终端执行这一条命令，将返回的主机公钥粘回页面，独立核对指纹后保存。详见[主机管理](docs/USER_GUIDE.md#主机管理)。
2. **配置模型**。在模型管理中选择供应商，输入 API Key 并点击“获取模型列表”。选好文本对话模型后保存。为 SRE 和审核分别启用不同模型。自定义兼容服务仍可手动填写。
3. **发起诊断**。例如输入“应用响应时间从 200 毫秒升到 2 秒，请检查 CPU、内存和 IO”。在报告中点选 E1、E2 等编号查看证据。
4. **复盘**。从诊断历史继续追问、导出报告，或按请求编号查询审计日志。

保存配置不会调用模型。手动测试、连接验证、发起诊断和追问可能产生模型费用。请勿在问题中输入密钥或敏感业务数据。

## 能力与限制

| 类别 | v1.2 |
| --- | --- |
| 运行方式 | 一台机器、四个容器、单管理员、SQLite 持久化队列 |
| 模型管理 | OpenAI、DeepSeek、硅基流动、OpenRouter、Groq、Mistral 和自定义兼容接口 |
| 主机管理 | 执行端生成专用密钥、一条命令安装受限公钥、主机指纹核对、启停和手动验证 |
| 指标 | 负载、CPU、内存、根分区和 inode、分页 IO、OOM、systemd 与预置服务 |
| 诊断预算 | 默认每轮 8 次采集和 180 秒，超时或审核拒绝即停止 |
| 数据 | API Key 和对话内容加密，完整会话默认保留 30 天，支持单独清除 |
| 执行边界 | 仅固定只读探测，不开放任意命令、日志全文、重启或自动修复 |

运行时无需外部聊天客户端、模型登录态、固定跳板机或 MCP 注册。浏览器静态资源随项目提供。

## 离线验证

安装依赖后，测试使用临时数据和模拟模型。浏览器测试额外需要本机 Chrome、Docker 和 Compose。

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.lock
/usr/bin/python3 -B -m unittest -v
python -B manage.py test tests -v 2
tests/smoke.sh
```

[开发与发布检查](docs/DEVELOPMENT.md) · [版本记录](CHANGELOG.md) · [交接](HANDOFF.md) · [后续工作](TODO.md)

## 许可

项目采用 [Apache License 2.0](LICENSE)。
