# wintool

English | [简体中文](README.zh.md)

> [!WARNING]
> **Early Development & Data Safety Warning**
>
> `wintool` is currently in **early active development**. Its offline Windows
> servicing, filesystem, registry, BCD, and disk imaging code directly modifies
> raw GPT partition tables, NTFS/FAT32 filesystems, Windows registry hives,
> WinSxS/CBS component state, and physical block devices without going through
> Windows or DISM.
>
> - **Do not run on irreplaceable production disks or unbacked-up data.**
> - Commands such as `image set-*`, `fs put`/`rm`/`mv`, and `bcd set` modify
>   disk images **in place**; `build --overwrite-device` **erases and
>   repartitions the entire target block device**.
> - Always create a full backup and verify changes on disposable disk copies or
>   virtual machines first, and double-check every target image or device path
>   before running write operations.

A standalone native C++20 tool for building, exporting, inspecting, and offline
servicing Windows disk images (ARM64, x64, and x86) on Linux and Android —
without requiring Windows, DISM, or loop/FUSE mounts.

## Features

- **Bootable Windows Disk & Media Creation**:
  - Build bootable GPT/UEFI Windows disk images (`raw`, `qcow2`, or whole block
    device with 512-byte or 4Kn sectors) directly from WIM, ESD, ISO, or UUP
    packages.
  - Export images as `wim`, `esd`, or bootable UEFI `iso`.
  - Verify GPT layout, FAT32 ESP, NTFS volume, BCD store, and boot files.
- **Native UUP Download & Offline Cumulative Update Servicing**:
  - Browse, plan, and download verified Windows Update packages from a
    `uup-api-go` catalog (default `https://api.classfun.cn/uup/v1`, configurable
    via `WINTOOL_UUP_API`) or directly from Windows Update SOAP/CompDB inputs.
  - Apply Servicing Stack Updates (SSU) and PSFX/PA31/MSDelta Cumulative
    Updates (LCU), Features on Demand (FOD), and language packs offline in pure
    in-memory zero-temp-file mode within a bounded memory footprint (`<= 512 MiB`
    peak RSS).
- **Offline DISM Equivalents (`wintool image ...`)**:
  - Packages, capabilities, optional features, provisioned AppX bundles, and
    component store maintenance (`analyze-components`, `cleanup-components`,
    `check-health`, `scan-health`, `revert-pending`).
  - Driver store management (`add-driver` from INF/dir/CAB/ZIP,
    `add-catalog-driver` from Microsoft Update Catalog, `remove-driver`,
    `export-driver`, `stage-driver`, `add-root-device`).
  - Internationalization (`intl`, `set-all-intl`, `set-ui-lang`,
    `set-user-locale`, `set-sys-locale`, `set-input-locale`, `set-timezone`,
    `gen-langini`).
  - Virtual edition upgrades (`set-edition`), unattended setup
    (`set-unattend`, `apply-unattend`), certificates (`add-certificate`),
    reserved storage, CatRoot2 recovery import, and specialize reset.
  - Direct offline Windows registry editing (`reg-list`, `set-registry`,
    `reg-create-key`, `reg-delete-key`, `reg-delete-value`) with dirty hive
    transaction log (`LOG1`/`LOG2`) replay; `repair-hives` fixes large values
    and component marks an older wintool stored wrongly, before the image
    first boots.
  - `retire-superseded` uninstalls what only superseded packages still hold.
    Updates do this themselves; the command is for images an older wintool
    updated, before they first boot.
  - `cleanup-components` removes what a cumulative update replaced, as
    `StartComponentCleanup` does; `--check` only reports it. The checkpoint
    update stays, because later updates are deltas to it. `--reset-base` frees
    no more space: it only makes the installed updates permanent.
  - `add-package` refuses a cumulative update that would not fit
    (`insufficient_space: required=N update=N reserve=N available=N`, in
    bytes): it needs 2.5 times the size of the `.msu`, and
    the reserved storage of Windows. Its result lists services that lost their
    file (`missing_service_files`), as `check-services` does for a whole image.
- **Direct Partition Filesystem Access (`wintool fs ...`)**:
  - `ls`, `get`, `put`, `mkdir`, `rm`, and `mv` directly against Windows NTFS
    and EFI FAT32 partitions inside raw or QCOW2 disks.
- **BCD Editor & WMI Maintenance**:
  - Full offline `bcdedit`-equivalent operations (`enum`, `set`, `deletevalue`,
    `copy`, `delete`, `default`, `timeout`, `displayorder`, `export`, `import`).
  - Offline WMI repository inspection and MOF compilation (`wmi keys`,
    `roundtrip`, `compile`, `rewrite`).
- **Microsoft Update Catalog Client (`wintool catalog ...`)**:
  - Search updates/drivers by KB number, title, or hardware ID, list files, and
    download digest-verified packages.
- **JSON-RPC Job Service**:
  - Background worker mode (`serve SOCKET` / `rpc SOCKET JSON`) with streaming
    JSON progress phases for UI/daemon integration.

## Requirements

- CMake 3.20+, C/C++20 compiler, `make`/`gmake`, `bash`, and `git`
- System development libraries:
  - `libcurl` (>= 7.85)
  - `OpenSSL` (`libcrypto`)
  - `libxml2`
  - `zlib`
  - `pthreads`
- Autotools (`autoconf`, `automake`, `libtool`, `pkg-config`) for building the
  vendored submodules (`ntfs-3g`, `wimlib`, `hivex`) via `cmake/prepare-libs.sh`.

## Building

Initialize the pinned submodules first:

```bash
git submodule update --init --recursive
```

Configure and build with CMake (patches under `patches/` are applied
automatically by `scripts/patch.sh`):

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
```

The resulting binary is `build/wintool` (and installs to `bin/wintool`).

## Usage Overview

Run `wintool --help` for the complete command reference.

### Build & Inspect Images

```bash
# List images inside an ISO, WIM, or ESD
wintool inspect Win11_ARM64.iso

# Build a bootable QCOW2 disk image
wintool build Win11_ARM64.iso --index 1 --size-mib 65536 --format qcow2 --output win11.qcow2

# A VHDX has its full size from the start. With --dynamic it grows, up to 2 TiB
wintool build Win11_ARM64.iso --index 1 --size-mib 2097152 --format vhdx --dynamic --output win11.vhdx

# Export as a bootable UEFI ISO or ESD
wintool build Win11_ARM64.iso --index 1 --format iso --output out.iso

# Verify GPT, NTFS, BCD, and boot files
wintool verify win11.qcow2
```

### Build from UUP

```bash
# List available updates from the catalog service
wintool uup updates --architecture arm64

# Download and build a bootable QCOW2 disk directly from UUP
wintool uup build \
  --cache-dir ./uup-cache \
  --architecture arm64 \
  --language en-us \
  --edition PROFESSIONAL \
  --output win11-arm64.qcow2
```

Set `WINTOOL_UUP_API` to point to a custom `uup-api-go` instance (defaults to
`https://api.classfun.cn/uup/v1`).

### Offline Image Servicing & Registry

```bash
# Show edition, build, and UBR
wintool image info win11.qcow2

# Add drivers from a folder, CAB, ZIP, or Microsoft Update Catalog
wintool image add-driver win11.qcow2 ./virtio-drivers --recurse
wintool image add-catalog-driver win11.qcow2 <UPDATE_ID>

# Apply a cumulative update MSU, FOD CAB, or language pack ESD
wintool image add-package win11.qcow2 windows11.0-kb5043080-arm64.msu

# Query and edit offline registry hives
wintool image reg-list win11.qcow2 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
wintool image set-registry win11.qcow2 'HKLM\SYSTEM\CurrentControlSet\Services\MySvc' Start REG_DWORD 3

# Read named switches back, and turn them on or back to Windows' defaults in one step
wintool image get-tweaks win11.qcow2
wintool image set-tweaks win11.qcow2 device-encryption-off=on hibernation-off=on rdp=on
```

### Partition Filesystem & BCD

```bash
# Browse and transfer files inside the Windows NTFS or EFI FAT32 partition
wintool fs ls win11.qcow2 windows /Windows/System32
wintool fs put win11.qcow2 windows ./unattend.xml /Windows/Panther/unattend.xml --overwrite

# Inspect and edit the EFI BCD store
wintool bcd enum win11.qcow2
wintool bcd set win11.qcow2 '{default}' testsigning on
```

### Microsoft Update Catalog

```bash
wintool catalog search "PCI\\VEN_1AF4&DEV_1041"
wintool catalog download <UPDATE_ID> ./drivers --extract
```

## Submodules & Patches

`wintool` pins seven upstream libraries under `libs/`, with project-specific
patches under `patches/`:

| Submodule | Path | Purpose |
| --- | --- | --- |
| `fatfs` | `libs/fatfs` | FAT32 EFI System Partition formatting & I/O |
| `hivex` | `libs/hivex` | Offline Windows registry hive reading & in-memory editing |
| `jsoncpp` | `libs/jsoncpp` | JSON CLI output & RPC serialization |
| `libmspack` | `libs/libmspack` | CAB archive decompression |
| `libudfread` | `libs/libudfread` | UDF ISO image reading |
| `ntfs-3g` | `libs/ntfs-3g` | NTFS volume creation & offline file/security operations |
| `wimlib` | `libs/wimlib` | WIM/ESD reading, extraction, and creation |

## License

This project is licensed under the **GNU General Public License v3.0** — see
[LICENSE](LICENSE) for the full text.

Third-party libraries included as Git submodules under `libs/` remain governed
by their respective upstream licenses.
