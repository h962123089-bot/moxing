# 墨行 (InkClash) 云端构建

基于 FlClash v0.9.6-pre.4（concord-net/FlClash，GPL-3.0，见 LICENSE）的水墨风改造版，
包名 `com.oooo.inkclash`，应用名「墨行」，备份恢复功能保留。改造说明见 overlay 里的
`NOTICE-INKCLASH.md`。

## 仓库结构

- `overlay/`：相对上游的文本文件改造（主题、字体注册、文案、底栏、仪表盘、包名/版本等），
  构建时原样覆盖到上游源码树对应路径。
- `overlay-b64/`：二进制资产（马善政书法体、水墨图标）的 base64 文本，构建时解码还原。
- `deletions.txt`：要从上游删除的文件（旧版 webp 图标）。
- `.github/workflows/build.yml`：云端构建流程。

## 怎么构建

GitHub 仓库页 → Actions → build-moxing → Run workflow。改动 overlay 并推送到 main
也会自动触发。构建完成后在该次运行页面下载 `moxing-apk` artifact（arm64 APK）。

流程：克隆上游指定 tag（含 concord / prism_ui 子模块）→ 套 overlay →
装 Flutter 3.50.2 / JDK 17 / NDK r28c / Go → `flutter pub get` + gen-l10n →
`dart tool/package.dart android --arch arm64`。

## 签名说明

- 若仓库 Secrets 配置了 `KEYSTORE`（base64）、`KEY_ALIAS`、`KEYSTORE_PASSWORD`、
  `KEY_PASSWORD`，用正式 keystore 签名。
- 否则用缓存的 debug keystore 签名：多次 CI 构建签名一致，可互相覆盖安装；
  但与本地构建的签名不同，首次装 CI 版前需先卸载本地版（数据会清，先用备份恢复导出）。
  Actions 缓存长期不用可能被清，届时签名会变——长期方案是把 keystore 放进 Secrets。
