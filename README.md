# APAP Child Session Host

独立维护的 Windows x64 本地子会话宿主，AGPL-3.0-only，许可全文见 LICENSE。原作者 APAP contributors；原始工程：[Autopilot-AzurPromilia e0ef853](https://github.com/xeKapw/Autopilot-AzurPromilia/tree/e0ef8532cfb42d5c50e0d99b64837c2761d1beb2/native/ApapChildSessionHost)。

APAP NEXT 贡献者于 2026-12-24 整理修改版：改用 .NET 10，移除未使用的 UuConsole，加入本地系统兼容性判断、启动阶段与错误事件、取消、同一登录身份校验及 UU 桌面交接。保留标准输入输出协议。仅使用 Windows 原生子会话能力。

## 从源码构建

2026-12-24 的 next.3 新增 `ensure_scaling`，在当前 RDP 控件线程复查并按需恢复 SmartSizing，不重连。

版本以 Host.csproj 的 Version 为准。2026-12-24 的 next.2 移除已停用的环境修复链，环境配置仅由工作台备份与恢复；父进程退出时仅清理已核实的原登录。

如从发布包 `notices/child-session/` 取出文件，先将其中所有文件复制到空目录，去掉文件名末尾的一层 `.txt`。使用 Windows x64、.NET SDK 10.0.405，在 Host.csproj 所在目录运行：

```powershell
dotnet publish Host.csproj -c Release -o publish
./publish/apap_child_session_host.exe --self-test
./publish/apap_child_session_host.exe --self-test-worker
```

两次自检均应返回 0，不创建子会话。按随包 ChildHost.sha256 核对 publish 中的四个入口文件；主应用提供共享运行时。独立维护时保留许可、来源和修改说明，更新版本号及对应源文件清单。SessionCompatibility.cs 与工作台使用相同的版本规则，集成时核对内容。不要在本目录存放用户配置、凭据或运行记录。
