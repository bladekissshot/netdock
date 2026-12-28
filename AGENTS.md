# NetDock 项目约定

## 双平台交付

每次修改桌面运行代码或资源，都要兼容 Windows x64 和 macOS Apple Silicon。共用控制逻辑和配置格式，操作系统相关实现按目标平台选择。提交前执行 `npm test` 和 `cargo test --locked --manifest-path src-tauri/Cargo.toml`。推送后检查 GitHub Actions 的 Desktop 工作流，确认两个原生平台都通过测试、构建和启动检查。

## macOS 桌面版交付

在 Apple Silicon Mac 的仓库根目录执行 `npm run build:mac`，脚本会校验签名并原子替换 `~/Applications/NetDock.app`。用 `codesign --verify --deep --strict "$HOME/Applications/NetDock.app"` 核验签名。本地构建只保留个人应用程序中的 App，用户自行重启生效。随包 sing-box 需要 macOS 26。双平台的启动检查使用干净的 CI 环境，避免触发用户本机的自动连接策略。

## Windows 桌面版交付

每次修改影响桌面应用运行的代码或资源后，主动编译并直接替换仓库根目录的 `netdock.exe`，无需再次询问。只生成其他目录下的副本不算完成。仅修改文档时无需构建。

1. 如果根目录已有 `netdock.exe`，先将旧版备份到 `.netdock/`，使用唯一文件名并核对备份。
2. 在仓库根目录执行 `npm run build:desktop`，由发布脚本更新根目录的 `netdock.exe`。
3. 如果编译成功但 Windows 因旧版正在运行而拒绝覆盖，先将本次构建产物复制到根目录的临时文件并校验，再把占用中的旧文件移到 `.netdock/` 下的唯一备份路径，立即将临时文件改名为 `netdock.exe`。若改名失败且原路径为空，立即还原旧版。不要为替换文件强制结束 NetDock、OpenConnect 或 sing-box。
4. 比对根目录 `netdock.exe` 和本次构建产物的 SHA-256。默认产物为 `src-tauri/target/debug/netdock.exe`，设置了 `CARGO_TARGET_DIR` 时使用该目录下的 `debug/netdock.exe`。只有哈希一致才报告替换成功。
5. 如果旧进程仍在运行，说明下次从托盘退出并重新打开根目录的程序后，新代码才会生效。如果替换失败，说明具体原因和根目录当前版本。
