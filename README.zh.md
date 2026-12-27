# wintool

[English](README.md) | 简体中文

> [!WARNING]
> **早期开发阶段与数据安全提示**
>
> `wintool` 目前处于**早期活跃开发阶段**，尚未经过完整的生产级安全审计。本工具的
> 离线镜像构建与维护功能会直接读写原始 GPT 分区表、NTFS/FAT32 文件系统、Windows
> 注册表配置单元（Hive）、BCD 启动配置、WinSxS/CBS 组件存储乃至物理块设备，不经过
> Windows 系统或官方 DISM。
>
> - **请勿直接对不可替代的生产磁盘或未备份的重要数据执行写入操作。**
> - `image set-*`、`fs put`/`rm`/`mv`、`bcd set` 等命令会**原地修改**目标磁盘
>   镜像；`build --overwrite-device` 会**清空并重新分区整个目标块设备**。
> - 执行任何写入或原地维护命令前，请务必做好完整备份，先在可丢弃的镜像副本或
>   虚拟机中验证，并仔细核对目标镜像与设备路径。

一个独立的原生 C++20 工具，用于在 Linux 与 Android 上直接构建、导出、检查及离线
维护 Windows 磁盘镜像（支持 ARM64、x64 与 x86），无需 Windows 环境、DISM、loop
设备或 FUSE 挂载。

## 主要特性

- **可启动 Windows 磁盘与介质构建**：
  - 直接从 WIM、ESD、ISO 或 UUP 包生成可启动的 GPT/UEFI Windows 磁盘镜像（支持
    `raw`、`qcow2` 或整块物理设备，支持 512 字节与 4Kn 扇区）。
  - 支持将镜像导出为 `wim`、`esd` 或可启动 UEFI `iso`。
  - 校验 GPT 分区布局、FAT32 ESP、NTFS 卷、BCD 配置与引导文件。
- **原生 UUP 下载与离线累积更新集成**：
  - 通过 `uup-api-go` 目录服务（默认 `https://api.classfun.cn/uup/v1`，可通过
    `WINTOOL_UUP_API` 覆盖）或直接导入 Windows Update SOAP/CompDB 元数据，完成
    浏览、规划与校验下载。
  - 纯内存零临时文件离线集成服务堆栈更新（SSU）、PSFX/PA31/MSDelta 累积更新
    （LCU）、按需功能（FOD）与语言包，全流程峰值内存受控在 `<= 512 MiB` 以内。
- **离线 DISM 等价命令（`wintool image ...`）**：
  - 包、功能（Capability）、可选特性、预置 AppX 应用与组件存储维护
    （`analyze-components`、`cleanup-components`、`check-health`、`scan-health`、
    `revert-pending`）。
  - 驱动存储管理（支持从 INF/目录/CAB/ZIP 导入的 `add-driver`、从 Microsoft
    Update Catalog 下载集成的 `add-catalog-driver`、`remove-driver`、
    `export-driver`、`stage-driver`、`add-root-device`）。
  - 区域与语言设置（`intl`、`set-all-intl`、`set-ui-lang`、`set-user-locale`、
    `set-sys-locale`、`set-input-locale`、`set-timezone`、`gen-langini`）。
  - 虚拟版本切换（`set-edition`）、无人值守配置（`set-unattend`、
    `apply-unattend`）、证书导入（`add-certificate`）、保留存储管理、CatRoot2
    恢复导入及 specialize 状态重置。
  - 离线 Windows 注册表直接编辑（`reg-list`、`set-registry`、`reg-create-key`、
    `reg-delete-key`、`reg-delete-value`），支持脏注册表事务日志
    （`LOG1`/`LOG2`）回放；`repair-hives` 可在镜像首次启动前修复旧版 wintool
    写错格式的大值和漏写的组件标记。
  - `retire-superseded` 卸载只剩被取代的包持有的组件。安装更新时会自动执行；
    该命令用于旧版 wintool 更新过、尚未首次启动的镜像。
  - `cleanup-components` 与 `StartComponentCleanup` 一样，删除被累积更新取代的
    内容；`--check` 只报告、不修改。检查点更新会保留，因为后续更新是相对于它的
    差分。`--reset-base` 不会再多释放空间，只会使已安装的更新不能卸载。
  - 空间不够时，`add-package` 会拒绝安装累积更新
    （`insufficient_space: required=N update=N reserve=N available=N`，单位字节）：
    需要 `.msu` 大小 2.5 倍的可用空间，另加 Windows 的保留存储。结果中的
    `missing_service_files` 列出更新后找不到程序文件的服务；`check-services`
    可检查整个镜像。
- **分区文件系统直接操作（`wintool fs ...`）**：
  - 直接对 `raw` 或 `qcow2` 镜像中的 Windows NTFS 分区与 EFI FAT32 分区执行
    `ls`、`get`、`put`、`mkdir`、`rm`、`mv`。
- **BCD 编辑器与 WMI 维护**：
  - 完整的离线 `bcdedit` 等价命令（`enum`、`set`、`deletevalue`、`copy`、
    `delete`、`default`、`timeout`、`displayorder`、`export`、`import`）。
  - 离线 WMI 仓库检查与 MOF 编译（`wmi keys`、`roundtrip`、`compile`、`rewrite`）。
- **Microsoft Update Catalog 客户端（`wintool catalog ...`）**：
  - 按 KB 编号、标题或硬件 ID 搜索更新与驱动，列出文件并下载经校验的安装包。
- **JSON-RPC 后台任务服务**：
  - 提供 `serve SOCKET` / `rpc SOCKET JSON` 后台工作进程模式，支持流式 JSON
    阶段进度上报，便于与前端或守护进程集成。

## 构建依赖

- CMake 3.20+、支持 C++20 的编译器、`make`/`gmake`、`bash`、`git`
- 系统开发库：
  - `libcurl`（>= 7.85）
  - `OpenSSL`（`libcrypto`）
  - `libxml2`
  - `zlib`
  - `pthreads`
- Autotools（`autoconf`、`automake`、`libtool`、`pkg-config`），用于由
  `cmake/prepare-libs.sh` 构建内置子模块（`ntfs-3g`、`wimlib`、`hivex`）。

## 构建方法

首先初始化已固定版本的 Git 子模块：

```bash
git submodule update --init --recursive
```

使用 CMake 配置并编译（`patches/` 下的补丁会由 `scripts/patch.sh` 自动应用）：

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
```

编译产物位于 `build/wintool`（安装路径为 `bin/wintool`）。

## 常用命令示例

运行 `wintool --help` 可查看完整命令说明。

### 镜像检查、构建与导出

```bash
# 查看 ISO、WIM 或 ESD 中的镜像索引
wintool inspect Win11_ARM64.iso

# 构建可启动的 QCOW2 磁盘镜像
wintool build Win11_ARM64.iso --index 1 --size-mib 65536 --format qcow2 --output win11.qcow2

# VHDX 默认一开始就占满全部大小；加上 --dynamic 则按需增长，最大 2 TiB
wintool build Win11_ARM64.iso --index 1 --size-mib 2097152 --format vhdx --dynamic --output win11.vhdx

# 导出为可启动 UEFI ISO 或 ESD
wintool build Win11_ARM64.iso --index 1 --format iso --output out.iso

# 校验 GPT、NTFS、BCD 与引导文件
wintool verify win11.qcow2
```

### 从 UUP 直接构建

```bash
# 查询目录服务中的可用更新
wintool uup updates --architecture arm64

# 直接从 UUP 下载并构建可启动 QCOW2 镜像
wintool uup build \
  --cache-dir ./uup-cache \
  --architecture arm64 \
  --language en-us \
  --edition PROFESSIONAL \
  --output win11-arm64.qcow2
```

可通过环境变量 `WINTOOL_UUP_API` 指定自定义 `uup-api-go` 服务地址（默认为
`https://api.classfun.cn/uup/v1`）。

### 离线镜像维护与注册表编辑

```bash
# 查看镜像版本、构建号与 UBR
wintool image info win11.qcow2

# 从目录、CAB、ZIP 或 Microsoft Update Catalog 导入驱动
wintool image add-driver win11.qcow2 ./virtio-drivers --recurse
wintool image add-catalog-driver win11.qcow2 <UPDATE_ID>

# 离线集成累积更新 MSU、按需功能 CAB 或语言包 ESD
wintool image add-package win11.qcow2 windows11.0-kb5043080-arm64.msu

# 查询与修改离线注册表
wintool image reg-list win11.qcow2 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
wintool image set-registry win11.qcow2 'HKLM\SYSTEM\CurrentControlSet\Services\MySvc' Start REG_DWORD 3

# 读回系统开关的真实状态，并一次性打开或恢复 Windows 默认值
wintool image get-tweaks win11.qcow2
wintool image set-tweaks win11.qcow2 device-encryption-off=on hibernation-off=on rdp=on
```

### 分区文件操作与 BCD 编辑

```bash
# 读写 Windows NTFS 或 EFI FAT32 分区中的文件
wintool fs ls win11.qcow2 windows /Windows/System32
wintool fs put win11.qcow2 windows ./unattend.xml /Windows/Panther/unattend.xml --overwrite

# 查看与修改 EFI BCD 启动配置
wintool bcd enum win11.qcow2
wintool bcd set win11.qcow2 '{default}' testsigning on
```

### Microsoft Update Catalog 查询与下载

```bash
wintool catalog search "PCI\\VEN_1AF4&DEV_1041"
wintool catalog download <UPDATE_ID> ./drivers --extract
```

## 子模块与补丁

`wintool` 在 `libs/` 下固定了 7 个上游依赖库，并在 `patches/` 目录维护项目所需补丁：

| 子模块 | 路径 | 用途 |
| --- | --- | --- |
| `fatfs` | `libs/fatfs` | FAT32 EFI 系统分区格式化与读写 |
| `hivex` | `libs/hivex` | 离线 Windows 注册表 Hive 解析与内存编辑 |
| `jsoncpp` | `libs/jsoncpp` | JSON CLI 输出与 RPC 序列化 |
| `libmspack` | `libs/libmspack` | CAB 压缩包解包 |
| `libudfread` | `libs/libudfread` | UDF 格式 ISO 镜像读取 |
| `ntfs-3g` | `libs/ntfs-3g` | NTFS 卷创建及离线文件与安全描述符操作 |
| `wimlib` | `libs/wimlib` | WIM/ESD 镜像读取、释放与打包 |

## 许可证

本项目基于 **GNU General Public License v3.0** 协议开源，详见 [LICENSE](LICENSE)。

`libs/` 下以 Git 子模块形式引入的第三方库仍遵循其各自的上游开源许可证。
