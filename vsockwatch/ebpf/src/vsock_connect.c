// vsock_connect.c — eBPF probe for docs/vsock-connect-detection.md.
//
// Detects an AF_VSOCK connect(2) targeting the Cerberus enclave's (CID,
// port) from ANY process, by hooking the syscalls:sys_enter_connect
// tracepoint and inspecting the userspace sockaddr the caller passed in.
// Filtering happens entirely in-kernel, so only genuine vsock-to-enclave
// connects ever reach the ring buffer — no post-filtering needed on the Go
// side (contrast with the auditd path in audit.go, which has to post-filter
// because auditd itself can't decode the sockaddr in the rule).
//
// Deliberately NOT a CO-RE program: it reads no kernel-internal struct
// (task_struct, socket, etc.) whose layout could change across kernel
// versions or require BTF relocations. It only touches:
//   - struct sockaddr_vm — a stable UAPI structure (linux/vm_sockets.h),
//     copied from the CALLING PROCESS'S OWN userspace argument to connect(),
//     not a kernel-internal structure at all.
//   - struct trace_event_raw_sys_enter — the tracepoint's argument struct,
//     whose {common_type, common_flags, common_preempt_count, common_pid,
//     id, args[6]} layout has been part of ftrace's stable ABI for well
//     over a decade (used unchanged by bcc/libbpf-tools since long before
//     CO-RE existed).
//   - generic eBPF helpers (bpf_get_current_pid_tgid, bpf_probe_read_user,
//     ringbuf helpers) — never kernel-version-dependent.
//
// This means the compiled object needs NO kernel BTF and no vmlinux.h to
// build, and (unlike a CO-RE program) will load on any kernel with
// BPF_PROG_TYPE_TRACEPOINT + BPF_MAP_TYPE_RINGBUF support (5.8+) — but it
// has NOT been load-tested against a live kernel as part of this change: the
// development sandbox this was written in has no /sys/kernel/btf/vmlinux,
// no debugfs tracing tree, and no privilege to load BPF programs. Before
// deploying, a maintainer MUST:
//   1. Confirm this tracepoint's live format matches the struct below:
//        cat /sys/kernel/debug/tracing/events/syscalls/sys_enter_connect/format
//      (or /sys/kernel/tracing/... if debugfs isn't mounted at the usual
//      path) and diff the field order/offsets against trace_event_raw_sys_enter.
//   2. Load the compiled object and confirm the verifier accepts it.
//   3. Drive an actual vsock connect (e.g. a throwaway test binary) and
//      confirm an event is emitted with the expected pid/uid/comm.
// See docs/vsock-connect-detection.md §6 (testing plan) and §7 (this is a
// detective, not preventive, control regardless).

#include <linux/bpf.h>
#include <linux/types.h>

// Minimal libbpf-compatible macros, defined here instead of pulling in
// bpf_helpers.h, so this file has no dependency beyond the kernel's own
// UAPI headers (linux/bpf.h, linux/types.h) that any build host already has.
#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

// Generic eBPF helpers, declared directly against the stable numeric helper
// IDs in enum bpf_func_id (linux/bpf.h) — the same technique used by the
// kernel's own samples/bpf/*_kern.c before libbpf's bpf_helpers.h wrappers
// became the norm. Helper IDs are append-only and never renumbered, so this
// is stable across kernel versions.
static long (*bpf_probe_read_user)(void *dst, __u32 size, const void *unsafe_ptr) =
    (void *)BPF_FUNC_probe_read_user;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)BPF_FUNC_get_current_pid_tgid;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)BPF_FUNC_get_current_uid_gid;
static long (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) =
    (void *)BPF_FUNC_get_current_comm;
static __u64 (*bpf_get_current_cgroup_id)(void) = (void *)BPF_FUNC_get_current_cgroup_id;
static void *(*bpf_map_lookup_elem)(void *map, const void *key) =
    (void *)BPF_FUNC_map_lookup_elem;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) =
    (void *)BPF_FUNC_ringbuf_reserve;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)BPF_FUNC_ringbuf_submit;

// AF_VSOCK is a stable kernel UAPI constant; unlike linux/vm_sockets.h's
// struct sockaddr_vm, the family *number* itself is defined in userspace
// libc headers (sys/socket.h), not a kernel UAPI header, so it's spelled out
// here rather than included.
#define AF_VSOCK 40

// The enclave's VSOCK CID and listening port: load-time constants, NOT
// literals. The Go loader (vsockwatch/ebpf/constants.go) rewrites these two
// .rodata variables from constants.EnclaveCID / constants.EnclaveListeningPort
// before the object is loaded, so the Go constants are the only copy and there
// is nothing here to keep in sync. The compiled-in 0 is deliberately NOT the
// real target; the loader refuses an object that lacks the variables.
volatile const __u32 enclave_cid = 0;
volatile const __u32 enclave_port = 0;

// sizeof(struct sockaddr_vm): 2-byte family + 2-byte reserved + 4-byte port +
// 4-byte cid + 1-byte flags + padding to sizeof(struct sockaddr) (16 bytes).
// See linux/vm_sockets.h and vsockwatch/vsockaddr.go (the Go-side twin of
// this decode).
#define SOCKADDR_VM_SIZE 16

// Mirrors the stable syscalls:sys_enter_connect tracepoint format. See the
// verification step in the file header comment before deploying to a new
// kernel/arch.
struct trace_event_raw_sys_enter {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;
    long id;
    unsigned long args[6];
};

// EV_FLAG_ADDR_UNREADABLE marks an event for a connect(2) whose sockaddr this
// program could not read: bpf_probe_read_user cannot fault in a user page the
// process has never touched (this program runs in a non-sleepable context),
// whereas the kernel's own copy_from_user at connect() time can. Silently
// dropping that connect would let a caller evade detection just by keeping
// the sockaddr on an untouched page, so it is reported instead -- the target
// is unknown, so the Go side classifies it Indeterminate (alert, never block).
#define EV_FLAG_ADDR_UNREADABLE 0x1

// vsock_connect_event is the wire format pushed to the Go-side ring buffer
// reader (ebpf/loader.go, event_codec.go). All fields are naturally aligned
// (uint64 at offset 16), so there is no compiler-inserted padding to account
// for on either side of the ABI. The first word is `flags` here; the LSM
// program (vsock_lsm.c) fills the same 40 bytes with the kernel tid in that
// word, which neither Go decoder surfaces -- only decodeConnectEvent reads
// flags, and only for this program's ring buffer. The previous use of this
// word here (the kernel tid) was never consumed by the Go side.
struct vsock_connect_event {
    __u32 flags; // EV_FLAG_*
    __u32 tgid;  // userspace-visible pid (top 32 bits of pid_tgid)
    __u32 uid;
    __u32 gid;
    __u64 cgroup_id;
    char comm[16]; // TASK_COMM_LEN
};

// Pin the layout the Go decoder (event_codec.go eventSize/offsets) reads; a
// change here without a matching decoder change fails the BPF build.
_Static_assert(sizeof(struct vsock_connect_event) == 40, "vsock_connect_event must be 40 bytes");
_Static_assert(__builtin_offsetof(struct vsock_connect_event, flags) == 0, "flags at 0");
_Static_assert(__builtin_offsetof(struct vsock_connect_event, tgid) == 4, "tgid at 4");
_Static_assert(__builtin_offsetof(struct vsock_connect_event, uid) == 8, "uid at 8");
_Static_assert(__builtin_offsetof(struct vsock_connect_event, gid) == 12, "gid at 12");
_Static_assert(__builtin_offsetof(struct vsock_connect_event, cgroup_id) == 16, "cgroup_id at 16");
_Static_assert(__builtin_offsetof(struct vsock_connect_event, comm) == 24, "comm at 24");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 16);
} events SEC(".maps");

// drops counts events lost because bpf_ringbuf_reserve failed (ring buffer
// full): the kernel discards them with no signal to userspace, which is a
// detection blind spot. One per-CPU u64 at key 0; the Go side sums the CPUs
// and raises a tamper-class alert on any increase (ebpf/drops.go).
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} drops SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_connect")
int handle_sys_enter_connect(struct trace_event_raw_sys_enter *ctx) {
    const void *uservaddr = (const void *)ctx->args[1];
    int addrlen = (int)ctx->args[2];

    // The kernel rejects a vsock connect shorter than sizeof(struct
    // sockaddr_vm) with -EFAULT (vsock_addr_cast), and a NULL address with
    // -EFAULT, so neither can be a successful vsock connect. Skipping them
    // here also keeps a short sockaddr_un at the end of a mapped page -- whose
    // 16-byte read below would spuriously fail -- from raising an event.
    if (uservaddr == 0 || addrlen < SOCKADDR_VM_SIZE) {
        return 0;
    }

    unsigned char buf[SOCKADDR_VM_SIZE] = {};
    __u32 flags = 0;
    if (bpf_probe_read_user(buf, sizeof(buf), uservaddr) != 0) {
        // Unreadable here (e.g. a page the process never touched -- the
        // kernel's own copy at connect() can fault it in, this program
        // cannot): the target is unknown, so report rather than drop.
        flags = EV_FLAG_ADDR_UNREADABLE;
    } else {
        __u16 family;
        __builtin_memcpy(&family, buf + 0, sizeof(family));
        if (family != AF_VSOCK) {
            return 0;
        }

        __u32 port, cid;
        __builtin_memcpy(&port, buf + 4, sizeof(port));
        __builtin_memcpy(&cid, buf + 8, sizeof(cid));
        if (cid != enclave_cid || port != enclave_port) {
            return 0; // a vsock connect, but not to the enclave — not our concern
        }
    }

    struct vsock_connect_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!ev) {
        // Ring buffer full: drop rather than block the caller, but count it so
        // userspace can report the blind spot instead of losing it silently.
        __u32 zero = 0;
        __u64 *dropped = bpf_map_lookup_elem(&drops, &zero);
        if (dropped) {
            __sync_fetch_and_add(dropped, 1);
        }
        return 0;
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid = bpf_get_current_uid_gid();
    ev->flags = flags;
    ev->tgid = (__u32)(pid_tgid >> 32);
    ev->uid = (__u32)uid_gid;
    ev->gid = (__u32)(uid_gid >> 32);
    ev->cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
