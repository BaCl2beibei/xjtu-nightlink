# XJTU NightLink

西安交通大学校园网的 Windows 自动重连脚本。适用于使用 Wenet 网页认证的 `XJTU_STU` 和 `XJTU_STU1`。每天 04:00–05:00 每五分钟检查一次，检测到外网中断时尝试重新认证。

## 安装

连接校园 Wi-Fi，在脚本目录打开 PowerShell，运行以下命令。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\XJTU-Reconnect.ps1 -Mode Setup
```

输入校园网上网账号、运营商和密码。普通校园网的运营商选项直接回车。脚本将密码用 Windows DPAPI 保存到本机，并为当前 Windows 用户注册 `XJTU-Campus-Reconnect` 计划任务。运行时，电脑需要保持唤醒且当前用户已登录。任务依赖脚本的现有路径，移动脚本后请在新目录重新运行设置。

## 检查

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\XJTU-Reconnect.ps1 -Mode Status
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\XJTU-Reconnect.Tests.ps1
```

`Status` 检查 Wi-Fi、认证门户和外网连通性。测试使用模拟网络响应和测试账号。运行日志位于 `%LOCALAPPDATA%\XJTU-Campus-Reconnect\reconnect.log`。

校园网登录入口和备用地址可见学校网信中心与西交网管会的说明。 [西安交大网络信息中心](https://nic.xjtu.edu.cn/info/1682/8605.htm) · [西交网管会](https://docs.xjtuana.com/docs/xjtu-network/quick-start.html)
