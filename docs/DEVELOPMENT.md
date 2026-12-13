# 开发与发布检查

项目以 Linux 和 Python 3.12 为目标。运行测试和命令时使用仓库根目录。新功能先补离线失败测试，修复后保留回归用例。

## 本地验证

```sh
/usr/bin/python3 -B -m unittest -v
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --only-binary=:all: -r requirements-dev.lock
python -m pip check
python -B manage.py test tests -v 2
ruff check .
ruff format --check .
node --check assets/ui.js
node --check assets/catalog.js
node --check assets/enroll.js
node --check assets/theme.js
docker compose config --quiet
```

第一组测试只依赖 Python 标准库及本地 Linux 工具。第二组由 Django 创建临时数据库、专用密钥和授权目录。安装脚本在临时 HOME 中运行，使用本机 `ssh-keygen` 和 Shell 夹具。它不读取现有部署状态。没有管理员凭据也能运行。

若要验证迁移，在新的开发目录内初始化临时数据，不能指向生产目录。

```sh
mkdir -p .work
export OPSGUARD_HOME="$(mktemp -d "$PWD/.work/schema.XXXXXXXX")"
python scripts/bootstrap.py
python manage.py prepare
python manage.py makemigrations --dry-run --check --noinput
python manage.py check
unset OPSGUARD_HOME
```

## 端到端验证

激活虚拟环境后运行 `tests/smoke.sh`。该脚本需要 Docker Compose、可用的 Docker 权限和 Google Chrome。默认浏览器路径为 `/usr/bin/google-chrome`，可以通过 `CHROME_BIN` 指定其他 Chromium 可执行文件。

每次测试创建随机项目名、临时目录、随机管理员密码和回环端口。测试专用 Compose 覆盖文件只在本脚本中加载。模型使用固定的 HTTP 模拟器。执行器容器没有网络，测试替换最底层 SSH 子进程调用，真实执行动作校验、主机公钥解析、凭证签发和消息通信。只允许用于隔离测试。

另一个仅测试用的镜像解包 OpenSSH 工具，运行时使用非特权用户、只读根目录、临时内存文件系统和 `--network none`。通过标准输入输出管道连接一次性 OpenSSH 进程，无监听端口、宿主机密钥或外部 SSH 连接。脚本验证初装和重复安装、返回的主机身份、错误公钥拒绝、七类探测和非预期命令拒绝。此镜像不用于部署。

浏览器脚本检查首次登录、密钥管理、安装命令复制与手动复制回退、主机确认失效、模型目录、连接验证、两步诊断、追问、导出、拒绝与取消、布局及暗色模式。容器检查涵盖角色文件权限、备份和恢复以及重启后的专用登录密钥。结束时停止并移除自己的测试容器。测试数据和截图保留于忽略的 `.work/` 内，不可公开上传整个目录。

## 发布准备

1. 检查本地 Git 提交身份和暂存清单。仅纳入已审阅的源文件、锁定依赖、文档与模拟截图。
2. 执行下列只读检查，检查暂存区和可达 Git 历史。没有提交时首次检查只覆盖暂存区。
3. 必要时生成可分发源码包，人工复核压缩包及文档截图。脚本不会提交、打标签、推送或发布。

```sh
git status --short
git diff --cached --check
git diff --cached --stat
python scripts/release.py
python scripts/release.py --archive
```

打包从 Git 索引逐项读取数据，输出到 `dist/`，附带 SHA-256 校验文件。未暂存的工作区改动不会进入压缩包。自动规则只能识别部分敏感内容，仍需人工复核。任何对外发布都需单独授权。

GitHub Actions 在 push 和 pull request 上运行测试，权限仅为读取仓库。工作流不调用真实模型、不注册 MCP、不连接真实被管主机，也不自动发布镜像或源码包。
