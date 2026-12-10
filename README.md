# kstuff-ng

Kernel helper payload for jailbroken PS5 consoles. It patches the kernel so the
console accepts **fake packages** (packages not signed by Sony), patches
`SceShellUI`/`SceShellCore` to mount them, and provides suspend/resume gates so
a mounted game survives the power flow.

Next-gen fork of [kstuff](https://github.com/EchoStretch/kstuff); keep an eye on
`git log` for provenance.

> Status: research/homebrew code. Everything runs in memory; **a reboot restores
> a clean console**.

## Support

The standard build enables FPKG support up to **13.60**. An opt-in build extends
the FPKG profiles to **14.10** (`FPKG_FW_14_PLUS=1`). ShellCore patch and
kernel offset tables cover every firmware listed in `src/core/offsets/` and
`src/core/shellcore_patches/` (…–14.23).

FPKG installation additionally depends on the console **target**:

| Firmware   | Retail              | TestKit | DevKit |
|------------|---------------------|---------|--------|
| ≤ 11.40    | direct A53 writes   | same    | same   |
| 11.60–13.60| MSGBUF profiles     | same    | same   |
| 14.00–14.10| MSGBUF profiles¹    | same¹   | same¹  |

¹ requires `FPKG_FW_14_PLUS=1`.

There is **no 11.50 profile**; the dispatch boundary lives in
`install_patch()` (`src/fpkg/fpkg_manager.c`) and is `<= 0x11400000` → SDBGP,
anything newer → MSGBUF. Firmwares without a profile are rejected by
`fpkg_patch_firmware_supported()` before any transport is touched.

Check support for a build with:

```sh
grep -n MAX_FIRMWARE include/fpkg-firmware-policy.h
```

### Firmware without an FPKG profile

If a ShellCore patch table exists but fw/target is missing from the FPKG
profiles, kstuff still loads, patches ShellUI and reports
`FPKG/resume disabled for this firmware/build`. Nothing is half-installed: the
FPKG installer is rejected up front.

## Build

### Docker (recommended)

The image pins the SQLite amalgamation by SHA-256; pass `SDK_SHA256` (and
optionally `SDK_URL`) to also pin the toolchain release — otherwise the latest
SDK release is fetched at build time.

```sh
./docker/build.sh                        # standard build -> kstuff.elf
./docker/build.sh FPKG_FW_14_PLUS=1      # experimental 14.x build
```

The image is built on demand from `docker/Dockerfile` and runs as your UID, so
artifacts stay yours.

### Host toolchain

Requirements beyond a working `clang`/`lld`:

- the [PS5 payload SDK](https://github.com/ps5-payload-dev/sdk) installed and
  `PS5_PAYLOAD_SDK` pointing at it,
- `yasm` and `nasm` (kernel stubs and the vendored isa-l_crypto objects),
- a host `gcc`,
- the SQLite 3.46.1 amalgamation built for the Prospero target, installed as
  `$PS5_PAYLOAD_SDK/target/user/homebrew/lib/libsqlite3.a` plus
  `$PS5_PAYLOAD_SDK/target/include/sqlite3.h` (see
  `.github/workflows/build.yml` for the exact commands and checksum).

```sh
make PS5_PAYLOAD_SDK=/path/to/sdk
```

Vendored modules live in `module/` and must be present:
`git submodule update --init --recursive`.

## Deploy

Send `kstuff.elf` with any ELF loader exposing port 9021 (for example
`ps5-elfldr` / `ps5-tools send`). The payload has to be loaded **after** the
jailbreak and **before** anything that mounts fake packages.

`main()` never returns: the SDK unmaps payload code on return and the workers
live inside it. The payload also refuses to load twice
(`kekcall CHECK` → `ps5-kstuff is already loaded`), so reloading requires a
reboot.

## Logs

`klog_printf`/`klog_puts` write to the kernel log. Serve it with
[`klogsrv`](https://github.com/ps5-payload-dev/klogsrv) (`nc <ps5> 3232`) — the
port is not opened by the payload itself. Expect a `[!] GET_BACKTRACE stock
response on lane1; retrying worker on lane0` line on MSGBUF firmwares; only
lane0 executes the worker, so the retry is part of the normal flow.
`FPKG patch installed successfully (1/0)` means cycle 1 / lane 0.

## Testing

- Mount a fake package from `SceShellUI` (or via ShadowMountPlus) and start it.
- Suspend the console with the game running and resume it: the resume gate
  (`src/core/shellcore_hooks/fpkg_resume.asm`) is fail-closed and returns `EIO`
  rather than letting the system hang.
- Socket FS/network helpers, trophy stubs and the `app.db` triggers come from
  `src/ldr/`; the triggers are idempotent and persist in `app.db` across
  reboots.

## Layout

| Path | Contents |
|------|----------|
| `src/core/` | r0gdb (kernel stub), IDT/sysent patching, per-firmware offsets |
| `src/fpkg/` | FPKG installer: manager, patch engine, A53/SDBGP/MSGBUF transport |
| `src/ldr/` | ShellUI/ShellCore watcher, syscall helpers, `app.db` triggers |
| `src/uelf/` | user-mode ELF shim used by the injected wrappers |
| `include/` | shellcore patch tables, firmware policies, public headers |
| `module/` | vendored BearSSL and isa-l_crypto |

## License

GPL-3.0, see `LICENSE`.
