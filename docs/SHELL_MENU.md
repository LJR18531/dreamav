# 资源管理器右键扫描

> 2026-11-28；代码：`dreamav/shell/context_menu.py`、`shell_menu_*` API。

## 使用

「关于」面板 → 「资源管理器右键扫描」→ 启用。

启用后：

- 文件右键：`使用 DreamAV 扫描`
- 目录右键：`使用 DreamAV 扫描`
- 目录空白处右键：`使用 DreamAV 扫描`

菜单调用：

```text
DreamAV.exe scan "<选中的文件或目录>" --quiet
```

只写当前用户 `HKCU\Software\Classes`，不需要管理员，不改 HKLM/系统全局菜单。
点「移除」删除这三个键。

## 边界

- 仅 DreamAV 发布包可用；源码运行时 `sys.executable` 是 python.exe，注册后命令不对，
  因此返回“不可用”，不会写注册表。
- 右键扫描会打开命令行窗口（CLI 输出）。
- 不做提权；受保护文件仍按 CLI 权限处理。
- 卸载/移动 exe 后旧菜单命令会失效，请重新启用或移除。

## 验证

`tests/test_context_menu.py`：命令引号转义、状态形状。真实注册表启用/删除需要在
发布包中手动验证；本轮未自动修改本机右键菜单。
