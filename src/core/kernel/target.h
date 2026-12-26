#ifndef TARGET_H
#define TARGET_H

#include "kernel/target_constants.hpp"

/* Compiled-in Google Pixel 2 (walleye, MSM8998) geometry for
 * 4.4.223-g52750b8f2138-ab6846512. Profile-supplied offsets still take
 * precedence through kernel/runtime_struct_offsets.h. */
namespace lsprivilege::kernel {
    inline constexpr const char *BUILD_VARIANT_LABEL = "pixel2";

    /* Kernel address layout.  The image is linked at 0xffffff8008080000;
     * KASLR slides the image mapping and linear map independently. */
    inline constexpr std::uintptr_t KIMAGE_TEXT_BASE = target::address::kImageTextBase;
    inline constexpr std::uintptr_t MTK_VADDR_BASE = target::address::kMtkVirtualBase;
    inline constexpr std::uintptr_t P0_PAGE_OFFSET = target::address::kPageOffset;
    inline constexpr std::uintptr_t P0_PHYS_OFFSET = target::address::kPhysicalOffset;
    inline constexpr std::uintptr_t KERNELSNITCH_IDENTITY_START =
            target::address::kKernelSnitchIdentityStart;
    inline constexpr std::uintptr_t KERNELSNITCH_IDENTITY_END =
            target::address::kKernelSnitchIdentityEnd;
    inline constexpr std::uintptr_t DIRECT_MAP_BASE = target::address::kDirectMapBase;
    inline constexpr std::uintptr_t DIRECT_MAP_END = target::address::kDirectMapEnd;
    inline constexpr std::uintptr_t VMEMMAP_START = target::address::kVmemmapStart;

    /* Device/profile defaults. */
    inline constexpr unsigned long long P0_KERNEL_PHYS_LOAD = 0x80080000ULL;
    inline constexpr unsigned long long QC_GKI_6_12_PHYS_LOAD = 0xc7800000ULL;
    inline constexpr unsigned long long XRING_KERNEL_PHYS_LOAD = 0x80200000ULL;

    /* Symbol offsets relative to _text (0xffffff8008080000). */
    inline constexpr unsigned long long INIT_TASK_OFF = 0x2035950ULL;
    inline constexpr unsigned long long INIT_CRED_OFF = 0x2040c98ULL;
    inline constexpr unsigned long long ROOT_TASK_GROUP_OFF = 0x22b4868ULL;
    inline constexpr unsigned long long SELINUX_ENFORCING_OFF = 0x23ee548ULL;
    inline constexpr size_t SELINUX_ZERO_BYTES = 1;

    /* KASLR leak symbols. random_table.boot_id[].data is the pointer field at
     * random_table + 0x148; loggers[0][1] is the slot holding &nfulnl_logger
     * once nfnetlink_log_init() has registered the ULOG logger. */
    inline constexpr unsigned long long SLIDE_NFULNL_LOGGER_OFF = 0x202ada0ULL;
    inline constexpr unsigned long long SLIDE_LOGGERS_0_1_OFF = 0x202acc8ULL;
    inline constexpr unsigned long long SLIDE_RANDOM_BOOT_ID_DATA_OFF = 0x20b2fd0ULL;
    inline constexpr unsigned long long SLIDE_SYSCTL_BOOTID_OFF = 0x254448cULL;

    inline constexpr unsigned long long INIT_TASK = KIMAGE_TEXT_BASE + INIT_TASK_OFF;
    inline constexpr unsigned long long INIT_CRED = KIMAGE_TEXT_BASE + INIT_CRED_OFF;
    inline constexpr unsigned long long ROOT_TASK_GROUP =
            KIMAGE_TEXT_BASE + ROOT_TASK_GROUP_OFF;
    inline constexpr unsigned long long SLIDE_NFULNL_LOGGER_IMAGE =
            KIMAGE_TEXT_BASE + SLIDE_NFULNL_LOGGER_OFF;
    inline constexpr unsigned long long SLIDE_LOGGERS_0_1_IMAGE =
            KIMAGE_TEXT_BASE + SLIDE_LOGGERS_0_1_OFF;
    inline constexpr unsigned long long SLIDE_RANDOM_BOOT_ID_DATA_IMAGE =
            KIMAGE_TEXT_BASE + SLIDE_RANDOM_BOOT_ID_DATA_OFF;
    inline constexpr unsigned long long SLIDE_INIT_TASK_IMAGE =
            KIMAGE_TEXT_BASE + INIT_TASK_OFF;
    inline constexpr unsigned long long SLIDE_ROOT_TASK_GROUP_IMAGE =
            KIMAGE_TEXT_BASE + ROOT_TASK_GROUP_OFF;
    inline constexpr unsigned long long SLIDE_SYSCTL_BOOTID_IMAGE =
            KIMAGE_TEXT_BASE + SLIDE_SYSCTL_BOOTID_OFF;

    inline constexpr int32_t TASK_THREAD_INFO_FLAGS_OFF = 0x00;

    /* 4.4 select(P) stack geometry: retained for the select stack route. */
    inline constexpr int32_t SELECT_WAITER_WORD_SHIFT = 6;

    /* 4.14 struct rt_mutex_waiter (0x50 bytes). */
    inline constexpr int32_t WAITER_TREE_PC_OFF = 0x00;
    inline constexpr int32_t WAITER_TREE_RIGHT_OFF = 0x08;
    inline constexpr int32_t WAITER_TREE_LEFT_OFF = 0x10;
    inline constexpr int32_t WAITER_PI_TREE_PC_OFF = 0x18;
    inline constexpr int32_t WAITER_PI_TREE_RIGHT_OFF = 0x20;
    inline constexpr int32_t WAITER_PI_TREE_LEFT_OFF = 0x28;
    inline constexpr int32_t WAITER_TASK_OFF = 0x30;
    inline constexpr int32_t WAITER_LOCK_OFF = 0x38;
    inline constexpr int32_t WAITER_PRIO_OFF = 0x40;
    inline constexpr int32_t WAITER_DEADLINE_OFF = 0x48;

    /* 4.4 task_struct offsets used by the fake waiter task. */
    inline constexpr int32_t FAKE_TASK_USAGE_OFF = 0x30;
    inline constexpr int32_t FAKE_TASK_PRIO_OFF = 0x70;
    inline constexpr int32_t FAKE_TASK_NORMAL_PRIO_OFF = 0x78;
    inline constexpr int32_t FAKE_TASK_TASK_GROUP_OFF = 0x3b0;
    inline constexpr int32_t FAKE_TASK_PI_LOCK_OFF = 0x854;
    inline constexpr int32_t FAKE_TASK_PI_WAITERS_OFF = 0x860;
    inline constexpr int32_t FAKE_TASK_PI_BLOCKED_ON_OFF = 0x870;

    inline constexpr int32_t FAKE_WAITER_PRIO = 130;
    inline constexpr int32_t FAKE_LOCK_TOP_WAITER_PRIO = 100;
    inline constexpr int32_t FAKE_TASK_PRIO = 120;

    /* Payload page layout (user-buffer offsets; page address is
     * page_base - 0xec0 + offset). All slots must lie before 0x8ec0. */
    inline constexpr std::size_t FOPS_OFF = 0x1000;
    inline constexpr std::size_t LOCK_OFF = 0x1350;
    inline constexpr std::size_t W0_OFF = 0x2220;
    inline constexpr std::size_t FAKE_TASK_OFF = 0x3200;

    /* 4.4 mm_struct is 824 bytes and SLAB_HWCACHE_ALIGN rounds the SLUB
     * object stride to 832 (0x340); order-3 slabs hold 39 objects. */
    inline constexpr std::size_t MM_STRUCT_SZ = 0x340;
    /* sizeof(struct mm_struct), excluding SLAB_HWCACHE_ALIGN pad. */
    inline constexpr std::size_t MM_STRUCT_BYTES = 0x338;
    inline constexpr int32_t MM_ORDER = 3;
    inline constexpr std::size_t ORDER3_SIZE = 0x8000;
    inline constexpr std::size_t SKB_SEND_SIZE = 0x10000;
    inline constexpr std::size_t SKB_DATA_DELTA = 0xec0; /* payload_base = page_base - delta */
    inline constexpr int32_t KERNELSNITCH_COLLISIONS = 6;
    inline constexpr uint64_t ELF_FORMAT_OFF = 0x2062ab0ULL;
    inline constexpr uint64_t MM_BINFMT_OFF = 0x2c0ULL;

    /* Runtime geometry selected from the loaded kernel profile.  The compile
     * defaults above describe the Pixel 2; the Pixel 4 ABI values are kept
     * here so one binary supports both kernels. */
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
    };
} // namespace lsprivilege::kernel

#endif
