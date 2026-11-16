# File-system test images

Small disk images made **by Windows and macOS** (and Linux tools), used to check NOVA's
read-only file-system readers against independent implementations (`tools/fsref.py`).

| File | File system | Made by |
|---|---|---|
| `ntfs.raw` | NTFS | Windows |
| `fat12.raw` | FAT12 | mkfs.fat |
| `ext4.raw` | ext4 | mkfs.ext4 |
| `hfsplus.raw` | HFS+ | macOS |
| `apfs.raw` | APFS | macOS |

From the [dfvfs](https://github.com/log2timeline/dfvfs) project's `test_data`, Apache License 2.0
(`LICENSE.dfvfs`). Larger stress images are generated at test time by `tools/mkfsimg.py`.
