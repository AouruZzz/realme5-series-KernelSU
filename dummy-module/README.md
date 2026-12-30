# dummy_1b — Langkah 1B load-chain probe

Smallest possible out-of-tree module. It imports only `printk` (via
`pr_info`) plus the implicit `module_layout` CRC, and does nothing else.
Its only purpose is to prove, on the booted RMX2030 kernel
(`4.14.117-perf+`, CI mode `ksun-c63`), that the chain

`build (same tree/config/toolchain) -> vermagic -> MODVERSIONS CRC -> insmod -> rmmod`

works before any memory-access logic is written.

## How it is built

On branch `feat/dummy-module-1b` of
`AouruZzz/realme5-series-KernelSU`, the `ksun-c63` workflow builds this
module inside the same `BUILD_OUT` as the kernel itself (same prepared
trial tree, same `.config` = `trinket-perf_defconfig` +
`.github/ksun/ksun.config`, same pinned Proton Clang), then copies
`dummy_1b.ko` and `modinfo.txt` (vermagic + `__versions` CRCs) into
`out/diagnostics/dummy-1b/`, which is uploaded with the diagnostics
artifact (`rmx2030-ksun-c63-diagnostics-<run>`).

No signing is applied or needed on the active kernel:
`CONFIG_MODULE_SIG_FORCE` is not set in mode `ksun-c63`, so an unsigned
module loads with the unsigned-module taint (`kernel/module.c` in 4.14:
`-ENOKEY` is accepted when `!sig_enforce`). Do not sign it with an
untrusted key — a present-but-invalid signature is rejected.

## Device test (after downloading the diagnostics artifact)

```powershell
adb push dummy_1b.ko /data/local/tmp/
adb shell su -c 'insmod /data/local/tmp/dummy_1b.ko'
adb shell su -c 'dmesg | grep dummy_1b'
adb shell su -c 'lsmod | grep dummy_1b'
adb shell su -c 'rmmod dummy_1b'
adb shell su -c 'dmesg | grep dummy_1b'
```

Expected: `dummy_1b: loaded` on insmod, `dummy_1b: unloaded` on rmmod.
Failure modes and where they surface:

- `Invalid module format` / vermagic mismatch in dmesg: built against the
  wrong `UTS_RELEASE` — the CI build did not reproduce the active kernel.
- `no symbol version for module_layout` (or `printk`): MODVERSIONS CRC
  mismatch — the prepared tree/config used for the dummy differs from the
  booted kernel's. This is the exact failure 1B exists to detect cheaply.
- `Required key not available` / signature rejection: module was signed
  with an untrusted key, or `MODULE_SIG_FORCE` was re-enabled. Ship unsigned.

Rollback is just `rmmod dummy_1b`; nothing is made persistent.
