# 高质量<免费>交流群

[IPQ技术讨论群](https://qm.qq.com/q/v7nMhzB4oU)

# 高质量<付费>中转站

[Krill-Code](https://www.krill-code.com/register?invite=959NHQCZGT)

# 本地编译器

https://github.com/VIKINGYFY/OWRT-Tools.git

# 自用修改版插件

https://github.com/VIKINGYFY/packages.git

# OpenWRT-CI

官方版：

https://github.com/immortalwrt/immortalwrt.git

自用版：

https://github.com/VIKINGYFY/immortalwrt.git

# U-BOOT

高通版-沉心：

https://github.com/chenxin527/uboot-qsdk12.5-build.git

高通版-小猪：

https://github.com/1980490718/u-boot-2016.git

联发科-全新版：

https://github.com/VIKINGYFY/UBOOT-CI/releases

联发科-官方版：

https://drive.wrt.moe/uboot/mediatek

# 固件简要说明

在 Actions 手动运行 `MER1200G`、`MTK-ALL` 或 `QCA-ALL` 构建固件。固件信息中的构建时间可用于核对上游源码。

# 目录简要说明

workflows——自定义CI配置

Scripts——自定义脚本

Config——自定义配置

## MERCURY MER1200G v1

新增 **Actions → MER1200G → Run workflow**，默认源码 `VIKINGYFY/immortalwrt`、分支 `owrt`。本CI会应用保存的设备支持补丁，不要求先有一个已经收录板级改动的公开源码fork；也可在运行时修改SOURCE/BRANCH。源码与补丁不兼容时构建停止，不能忽略错误继续刷写。

MER1200G 的配置在 `Config/MER1200G.txt`，包含 SSH、中文 LuCI、双频无线、基本路由和 Vantage 主题及其中文翻译。主题通过 `Scripts/Packages.sh` 跟随上游 `main` 分支。

MER1200G 构建跳过 `video`、`pon_drivers` 和 `pon_userspace` 软件源，可选的 `PACKAGE` 参数也无法使用这三个源里的包。中文界面由 LuCI 简体中文语言包提供。时区、NTP 和软件镜像采用所选源码的默认配置。

该设备不合并面向大容量设备的 `GENERAL.txt`，不运行通用第三方软件大合集或默认IP/无线密码修改。默认LAN地址192.168.1.1，无线沿用源码默认值；需要添加软件可填写PACKAGE，镜像超出可用闪存会停止。PRIVATE.txt仍可作为本地自定义扩展，必需功能和单设备选择会在defconfig后复核。其它平台继续使用原流程。

编译结果保留原始镜像名，可从对应 Release 下载，附有完整配置、manifest、buildinfo、镜像容量报告、源码提交、升级元数据和 `SHA256SUMS`。勾选 `TEST` 时只生成并验证配置。手动运行 `Auto-Clean` 会清理 Release 和工作流运行记录，需要长期保存的固件请另存。

- `stock-ssh-installer.pyz`：电脑端单文件 SSH 首刷包，包含本次固件和安装器。支持匹配已记录原厂版本的 MER1200G Ver1.1，自动保存新机完整备份、绑定新机身份、演练并刷入，无需手工制作 `bundle`。流程见 [SSH 首刷说明](Tools/MER1200G-Stock-SSH/README.md)。新流程已加入离线核验，仍需新机实机验收
- `squashfs-sysupgrade.bin`：供**已完成原生分区迁移的MER1200G v1**后续升级使用。原厂及旧V2不能直接使用；本地首次迁移不是普通sysupgrade。
- `initramfs-kernel.RAM-ONLY.bin`：仅用于U-Boot从内存启动，不能写入闪存。
- CI通过仅证明编译、必需包、封装、容量和元数据检查通过。实际启动、无线客户端流量、首次迁移及后续升级需实机确认；LED/Reset GPIO尚未实现。

各板级文件的专业/通俗用途及来源见 [Patches/MER1200G/README.md](Patches/MER1200G/README.md)。

| CI文件 | 专业用途 | 通俗说明 |
| --- | --- | --- |
| `.github/workflows/MER1200G.yml` | 手动参数入口，复用WRT-CORE | 给MER1200G增加一个编译按钮 |
| `.github/workflows/WRT-CORE.yml` | 仅对MER1200G分流准备、配置与发布步骤 | 让这个小容量机型走自己的设置，其它机型照旧 |
| `Config/MER1200G.txt` | 单设备、功能与主题选择 | 这台路由器要装的软件清单 |
| `Patches/MER1200G/0001-native-support.patch` | 板级适配 | 把设备支持带进云编译 |
| `.github/scripts/prepare-mer1200g.sh` | 应用补丁并验证配置 | 检查机型、必需功能与内核启动补丁 |
| `.github/scripts/verify-mer1200g-images.py` | 验证uImage/LZMA/CRC、rootfs和overlay边界、安装包清单 | 检查生成的包格式对、放得下、功能没丢 |
| `.github/scripts/package-mer1200g.sh` | 提取并验证升级元数据，保留产物与生成发布说明/哈希 | 把固件和核对资料一起整理好，标清哪个包能升级 |
