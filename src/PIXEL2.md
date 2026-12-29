# CVE-2026-43499 (GhostLock) port for Google Pixel 2 (walleye)

Target: Pixel 2, Android 11 `RP1A.201005.004.A1`, `4.4.223-g52750b8f2138-ab6846512`
(MSM8998, kernel 4.4, 39-bit VA, 4K pages, no CFI).  The binary also still
supports the Pixel 4 profile (`--pixel4`); see `PIXEL4.md`.

## Profile

`src/core/main.cpp` contains the built-in Pixel 2 profile (`--pixel2`, or
auto-selected from the `4.4.` release when no entrypoint is supplied).
Per-target ABI geometry (`PIXEL4_ABI` and `PIXEL2_ABI`) lives in
`src/core/kernel/target_abi.h`; `src/core/kernel/target.h` keeps the compiled
Pixel 4 fallback constants, and the active profile supplies the Pixel 2 values
at runtime.  Image offsets are relative to `_text = 0xffffff8008080000`:

- `init_task` 0x2035950, `init_cred` 0x2040c98, `root_task_group` 0x22b4868
- `selinux_enforcing` 0x23ee548, `elf_format` 0x2062ab0
- `ashmem_misc` 0x211c648 (`.fops` at +0x10 = 0x211c658)
- `ashmem_fops` 0x1098578
- `futex_wake` 0xae374 (size 0x2b0)
- `sys_rt_sigreturn` body 0x9300-0x9854; `fpsimd.vregs` local at `sp+0x10`
- `futex_wait_requeue_pi`'s `rt_mutex_waiter` is at
  `sp_of_sys_rt_sigreturn - 0x188`, giving `waiter_off = 0xf8`
- direct function pointers (no CFI): `configfs_read_file` 0x1f4258,
  `configfs_write_file` 0x1f4384, `ashmem_ioctl` 0xa64bb4,
  `ashmem_compat_ioctl` 0xa65340, `ashmem_mmap` 0xa6538c,
  `ashmem_open` 0xa654f4, `ashmem_release` 0xa65564, `noop_llseek` 0x16b59c

`perf_event_open` is unavailable in the shell/app context on this kernel, so
use `--no-perf`: KASLR is recovered by the EL0 fault-latency page-table oracle,
and the non-perf KernelSnitch/select chain remains the write primitive:

```sh
make -C src lsprivilege
adb push build/native/lsprivilege /data/local/tmp/
adb shell chmod 755 /data/local/tmp/lsprivilege
adb shell /data/local/tmp/lsprivilege --pixel2 --no-perf
adb shell /data/local/tmp/lsprivilege --pixel2 --no-perf \
  --command 'id; /system/bin/setenforce 1'
```

The interactive root shell and `--command` / `-c` semantics, `--context`, and
`--log-file` work the same as on the Pixel 4.

## 4.4-specific mechanics

- `sizeof(mm_struct)` is 824 bytes (`0x338`), SLAB_HWCACHE_ALIGN gives an
  832-byte (`0x340`) object stride, and an order-3 slab holds 39 objects.
- `skb_shared_info` is 0x140 bytes, `SKB_MAX_HEAD(0)` = `0xec0`, and the reclaim
  SKB message is `0xec0 + 0x8000 = 0x8ec0` bytes: one kmalloc-4k linear head
  plus one order-3 frag.
- The `configfs_buffer` overlay uses the 4.4 layout (mutex count at 0x20,
  `needs_read_fill` at 0x48) and there is no `configfs_write_bin_file`.  A
  byte-wise write channel uses `configfs_write_file` with a `copy_from_user`
  that faults on a PROT_NONE page: the kernel's fault fixup and
  `fill_write_buffer()` zero-pad the lookahead bytes, while an aligned 8-byte
  source pointer + 9-byte write copies exact 8-byte non-zero chunks.  The
  select-race `rb_erase` only clobbers `fake_fops->llseek`; `pread`/`pwrite`
  never call llseek, so the table is not repaired through its own active
  `.write` slot.
- W3 zero writes clear the low bytes of `thread_info.flags` (TIF_SECCOMP is
  bit 11) and `seccomp.mode` at task+0x830, with the lookahead zeros staying
  inside those fields.
- The leak child's order-3 `mm_struct` slab is released deterministically:
  after warmup, pre-created user threads switch every allowed CPU out of any
  borrowed lazy `active_mm` reference, the leak memfd is closed last to freeze
  the now-empty target slab on the per-CPU partial list, and freeing one object
  from 16 `prepare` slabs drives the CPU-partial drain.  Fifteen spray slabs
  were already made partial before touching the target, so the node partial
  list is above `min_partial` and the empty target slab is discarded to the
  buddy allocator instead of remaining cached.
- Because all boot page blocks start as `MIGRATE_MOVABLE`, the target order-3
  slab is reclaimed with Movable user pages rather than a `GFP_KERNEL` SKB
  burst.  `512` order-3 SKB allocations immediately before the leak child
  exhaust Unmovable/Reclaimable free pages so the target slab falls back to a
  Movable page block; another `512` after the leak child and again after
  collision discovery pin the target's order-3/order-4 buddies so the freed
  target is inserted at the head of its order-3 list.  The capture VMA page
  tables are pre-faulted first, then an anonymous predrain (minimum 128 MiB,
  up to 1792 MiB, stopping near a 48 MiB MemFree reserve) empties the low-order
  Movable free lists while the target slab is pinned.  The capture mapping then
  faults 256 MiB (channel payload), copying the compact 4 KiB payload into
  every page; 32 blocked `sendmsg` threads with a 16385-byte
  control buffer provide a direct order-3 Unmovable capture for page blocks
  that were converted to Unmovable.  The adaptive predrain also keeps repeated
  runs working after earlier runs have left most of RAM free.
- KASLR is recovered without any write primitive by an unprivileged EL0
  fault-latency oracle (`route/sigreturn/kaslr_timing.cpp`).  A data load from
  a mapped kernel slot takes a permission fault through the full
  `do_page_fault()` path; an unmapped slot takes the shorter translation-fault
  path.  The scanner pins to the main CPU, warms for one second to reach the
  cpufreq ceiling, and takes the minimum of five full passes over the 65536
  2 MiB KASLR slots (plus the template tail).  The image template (`_text`
  relative, in 2 MiB slots) is 12 mapped text/rodata slots, 5 unmapped
  `__init` slots, and 3 mapped data/bss slots, stored per ABI in
  `target_abi.h`.  Thresholds come from the baseline timing mode and its upper
  adjacent bin; the unique full-template match gives the slide.  The 4.14
  Pixel 4 path keeps the old select/fake-VMA KASLR helper; the 4.4 Pixel 2
  path does not spawn that helper or use the fake-`mm->mmap` restore path.
- If the process cpuset excludes the Pixel 2 big cores 4/5 (for example the
  `/foreground` cpuset exposes 0-3 and 6-7), runtime config falls back to the
  two highest allowed CPUs instead of rejecting the profile; `KernelSnitch`
  scans that fail are retried up to three times.
