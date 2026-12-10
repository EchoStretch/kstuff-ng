# The A53 / `deci5s` transport

This note documents the wire protocol used by `src/fpkg/a53_transport.c` to make
the console's **A53 coprocessor** do kernel writes for us. It exists because the
transport is ~2.6 klines with no specification; everything below is measured
from the code and from captures on retail hardware. Corrections welcome.

The A53 side is Sony's `SceDeci5s` debug/helper service. The host side opens a
`/dev/mp4/dump` coredump session, wraps SDBGP commands in a `deci5s` envelope
and posts them through an MP4 mailbox. The A53 then reads/writes **physical**
memory on our behalf — which is exactly what installing FPKG patches needs, and
what a plain payload cannot do without its own kernel R/W.

## Security context

All work happens with the caller's `ucred` temporarily swapped to
`SYSCORE_AUTH_ID = 0x4800000000000007` (`a53_transport.c:44`, `swap_auth()`),
i.e. the identity of `SceSysCore`. Without it the MP4 device open/ioctls are
denied. The swap is restored on the way out.

## Session bring-up

`initialize_mailbox()` (`:319`) is a handshake, not just an `open()`:

1. `revoke("/dev/mp4/dump")` – drop stale grants.
2. `open("/dev/mp4/dump", O_RDONLY)` + a `kqueue` `EVFILT_READ` watch.
3. `ioctl(IOCTL_START = 0x800c410b, context)` starts a coredump session
   (`context[0] = 12` is the observed request value; the C2P command class
   `MP4_COREDUMP_CMD = 0x20303000` is a separate constant, used later to build
   `GET_MSGBUF` subrequests via `coredump_command()`).
4. Wait for the first coredump event (10 s).
5. `ioctl(IOCTL_ALTER_STATE = 0x40184115, context)` and validate the reported
   phase bits (3, 7 or 15).
6. One `kernel_copyout` snapshot of the mailbox page (`g_mp4sc`, 0x1000 bytes)
   locates the `state`/`flags`/`size`/`iommu`/`buffer` slots: `flags` carries
   the `0x212` handshake marker, `state` sits 4 or 8 bytes before it depending
   on kernel generation (`:390-419`). The layout table
   `g_mailbox_layouts[]` (`:138-146`, six generations from 1.x to 11.40) is the
   cross-check for the offsets relative to the MP4 softc.
7. `IOCTL_FINISH` (`0x8008410f`) closes the handshake; the mailbox stays usable
   for packets until `a53_transport_shutdown()`.

The MP4 device is found by walking `KERNEL_ADDRESS_BUS_DATA_DEVICES` looking for
the nameunit `"mp4\x00"` (`mp4sc`, `:305-314`).

## Envelope

Every request is a `deci5s` packet (`struct deci5s_hdr`, 0x28 bytes,
`_Static_assert` at `:120`) followed by an SDBGP command block:

```c
struct deci5s_hdr {
    uint32_t magic;        // 0x73354450 "PD5s"
    uint32_t self_size;    // 0x28
    uint32_t packet_size;
    uint32_t src;          // 0x80FF0180 (kernel)
    uint32_t dst;          // 0x80FF0201 (MP4)
    uint32_t protocol_id;  // 0x20000201 (SDBGP)
    uint32_t attr;
    uint32_t user_data;
    uint64_t timestamp;
};
```

Both `src`/`dst` are fixed. `initialize_outer()` (`:750`) fills the envelope and
sets `code = total_size - sizeof(struct deci5s_hdr)` — SDBGP sizes start at the
SDBGP header, **not** at the outer one (the comment at `:760-763` explains why a
constant here is wrong for variable-size commands).

Requests aimed at **lane1** additionally carry a 0x40-byte legacy prefix in
front of the SDBGP block (`:1833-1847`): magic, `self_size`/`packet_size` 0x28,
and `0x11` at offset 0x30. Lane0 packets have no prefix.

## SDBGP commands

`struct sdbgp_command` (0x18 bytes) heads each command; `type` is the opcode:

| Opcode | Direction | Use |
|---|---|---|
| `0x01040021` `READ_MEMORY` | request | read physical memory |
| `0x02040021` `RES_READ_MEMORY` | response | |
| `0x01040031` `WRITE_MEMORY` | request | write physical memory |
| `0x02040032` `RES_WRITE_MEMORY` | response | |
| `0x01010010` `GET_CONF` | request | A53 identity/version |
| `0x02010010` `RES_GET_CONF` | response | |
| `0x01050030` `GET_BACKTRACE` | request | **run our worker** (below) |
| `0x02050030` `RES_GET_BACKTRACE` | response | |
| `0x01190201` `GET_MSGBUF` | request | publish a table on a lane |

Memory arguments (`struct deci5s_mem_arg`, `:67`) carry `mem_type =
MEM_TYPE_PA_TO_EL3 (0x020000)` — addresses are **physical** — plus an
`access_size` bitfield and `addr`/`size`. Limits: `SDBGP_MAX_WRITE_CHUNK`
0x10000 per write, `SDBGP_BATCH_READ_MAX` 20 reads per packet, mixed writes cap
at 10 items / 0x100 per batch item.

Responses are parsed by scanning for the `RES_*` counterpart and checking the
sequence number, the returned address/size and the transferred count
(`parse_read_response` `:983`, `parse_write_response` `:1021`). A malformed
response is reported field by field (`:771-790`) and aborts the transaction.

## Lanes

Two logical lanes exist: `A53_CORE_LANE0` and `A53_CORE_LANE1`
(`a53_transport.h:15`). Empirically **only lane0 executes the injected worker**;
lane1 answers with the stock `GET_BACKTRACE` body. `invoke_backtrace_pair()`
(`:2540`) therefore tries lane1 first, detects the stock response
(`read_worker_deci_result() == 1`, `:2466`) and retries on lane0 — which is why
the log line `[!] GET_BACKTRACE stock response on lane1; retrying worker on
lane0` is **normal**, not a failure.

Lane-scoped state is separate: lane1's MDSR lives at `ds + 0x80000` with VA
`0x88780000`, lane0 at `ds + 0x208` with VA `0x88700000` (`:2371-2372`).

## MDSR

The **MDSR** is the A53 message descriptor (magic `0xcbb3d18a1aa5daef`, found
at `oberon + 0x600000`/`0x700000` — with `+0x780000` also required to match —
fields at `ds + 0x208`: `offset`, `size`, `last`, `count`). It describes the message buffer the A53 currently consumes,
so it must be **quiescent** before we repurpose it:

- `a53_transport_msgbuf_wait_quiet()` (`:1903`) requires three consecutive
  identical reads (1 s poll, up to 15 reads) and rejects `count != 0`,
  `size > 0x1000000`, `offset > 0x10000`.
- `msgbuf_mdsr_snapshot()` copies the descriptor page into a disposable DMA
  page; `msgbuf_mdsr_arm()` points it at our buffer; `msgbuf_mdsr_restore()`
  puts the original back. Any failure is announced with
  `fpkg_notify_critical()` because the A53 state is then uncertain.

## Running the worker

`GET_BACKTRACE` is abused as a "run this" call: the request carries a bootstrap
plan (nonce + records) after the command header, and the worker (AArch64, built
from `fpkg_bootstrap_worker.S`) is published into the DMA aperture
(`A53_DMA_SOURCE_OFF = 0x4000`). The worker applies the records (physical writes)
and returns a marker + verified counter, decoded by
`fpkg_bootstrap_decode_deci_result()` and validated against the record count and
nonce. A worker-shaped response without the marker means an interrupted worker;
a stock-shaped one is retried on lane0.

## Failure handling

Every stage funnels through `install_stage_failed()` and, when the A53 may have
been left mid-operation, `fpkg_notify_critical()` +
`FPKG_PATCH_REBOOT_REQUIRED`: after an uncertain failure the patch must not be
retried before a reboot. `a53_transport_shutdown()` runs before and after each
install attempt and the global kernel R/W lock (`kstuff_krw_lock`) is held so
the ShellUI patcher cannot interleave.

## Related

- `fpkg_patch.c` – records, modes and the patch engine that feeds this
  transport.
- `fpkg_bootstrap_*` – plan staging/validation and the worker itself.
- `include/fpkg-firmware-profile.h` – per-firmware `shell_site`/`shell_call`
  tables (positional), and `fpkg_profiles.inc` for the remaining parameters.
