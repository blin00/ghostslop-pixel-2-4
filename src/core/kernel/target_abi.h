#ifndef TARGET_ABI_H
#define TARGET_ABI_H

#include <cstddef>
#include <cstdint>

/* Per-target runtime ABI geometry.  Keep target-specific struct offsets and
 * SKB/reclaim geometry here instead of overwriting the compiled-in Pixel 4
 * fallbacks in kernel/target.h. */
namespace lsprivilege::kernel {
    struct FakeTaskGeometry {
        int32_t usage_off;
        int32_t prio_off;
        int32_t normal_prio_off;
        int32_t task_group_off;
        int32_t pi_lock_off;
        int32_t pi_waiters_off;
        int32_t pi_top_task_off; /* 0: no pi_top_task field on 4.4 */
        int32_t pi_blocked_on_off;
    };

    struct FileOpsGeometry {
        size_t ioctl_off;
        size_t compat_ioctl_off;
        size_t mmap_off;
        size_t open_off;
        size_t release_off;
    };

    /* Kernel-image mapped/init-hole/mapped slot template for the EL0
     * fault-latency KASLR leak (used by the 4.4 Pixel 2 path). */
    struct KaslrTimingGeometry {
        uint32_t mapped_prefix_slots;
        uint32_t unmapped_hole_slots;
        uint32_t mapped_suffix_slots;
    };

    struct TargetAbiGeometry {
        bool is_linux_4_4;
        size_t mm_struct_stride;
        size_t mm_struct_bytes;
        size_t skb_data_delta;
        size_t reclaim_message_bytes;
        uint64_t elf_format_off;
        uint64_t mm_binfmt_off;
        int32_t default_waiter_off;
        FakeTaskGeometry fake_task;
        FileOpsGeometry fops;
        KaslrTimingGeometry kaslr_timing;
    };

    inline constexpr TargetAbiGeometry PIXEL2_ABI{
            true,
            0x340,
            0x338,
            0xec0,
            0xec0 + 0x8000,
            0x2062ab0ULL,
            0x2c0ULL,
            0xf8,
            FakeTaskGeometry{0x30, 0x70, 0x78, 0x3b0, 0x854, 0x860, 0, 0x870},
            FileOpsGeometry{0x40, 0x48, 0x50, 0x58, 0x68},
            KaslrTimingGeometry{12, 5, 3},
    };

    inline constexpr TargetAbiGeometry PIXEL4_ABI{
            false,
            0x380,
            0x370,
            0xe80,
            0xe80 + 0x8000,
            0x2a470c0ULL,
            0x2d0ULL,
            0xb0,
            FakeTaskGeometry{0x60, 0xa0, 0xa8, 0x350, 0x82c, 0x838, 0x848, 0x850},
            FileOpsGeometry{0x48, 0x50, 0x58, 0x60, 0x70},
            KaslrTimingGeometry{0, 0, 0},
    };
} // namespace lsprivilege::kernel

#endif
