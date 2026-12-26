# CVE-2026-43499 (GhostLock) port for Google Pixel 2 (walleye)

Target: Pixel 2, Android 11 `RP1A.201005.004.A1`, `4.4.223-g52750b8f2138-ab6846512`
(MSM8998, kernel 4.4, 39-bit VA, 4K pages, no CFI).  The binary also still
supports the Pixel 4 profile (`--pixel4`); see `PIXEL4.md`.

## Profile

`src/core/main.cpp` contains the built-in Pixel 2 profile (`--pixel2`, or
auto-selected from the `4.4.` release when no entrypoint is supplied).  Image
offsets are relative to `_text = 0xffffff8008080000`:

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
use `--no-perf` (the non-perf KernelSnitch/select chain is also the fallback):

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
- The parked helper's `mm->mmap` is restored by writing the full 824-byte
  `mm_struct` image back with `mmap` patched, so the two lookahead zero bytes
  land in SLUB's 8-byte padding instead of `mm_rb`.
- W3 zero writes clear the low bytes of `thread_info.flags` (TIF_SECCOMP is
  bit 11) and `seccomp.mode` at task+0x830, with the lookahead zeros staying
  inside those fields.
- The leak child's order-3 `mm_struct` slab is released deterministically:
  after warmup, a short user thread is run on each online CPU to drop lazy
  `active_mm` references that idle/kernel threads borrow from the leak child's
  KernelSnitch collision threads.  The leak memfd is then closed first (freezing
  the full target slab on the per-CPU partial list), pre/post objects are
  freed, and one object per spray/prepare slab is freed to force a CPU-partial
  drain that discards the now-empty target slab to the buddy allocator just
  before the order-3 SKB reclaim burst.
