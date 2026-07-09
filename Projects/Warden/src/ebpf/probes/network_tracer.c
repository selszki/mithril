/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
 * WARDEN - eBPF Network Tracer
 * Traces: socket creation, DNS queries, TCP/UDP connections, packet sizes
 */

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/net.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/dns.h>
#include <linux/skbuff.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

/* Max hostname length for DNS queries */
#define MAX_HOSTNAME_LEN 256
/* Buffer size for IP addresses */
#define MAX_IP_STR_LEN 64

/* DNS query event */
struct dns_event {
    u64 timestamp;
    u32 pid;
    u32 ppid;
    u32 uid;
    char query_host[MAX_HOSTNAME_LEN];
    u16 query_type;
    u16 id;
    int success;
};

/* Network connection event */
struct net_event {
    u64 timestamp;
    u32 pid;
    u32 ppid;
    u32 uid;
    int family;
    int type;
    int protocol;
    unsigned short sport;
    unsigned short dport;
    u32 saddr_ipv4;
    u32 daddr_ipv4;
    u32 saddr_ipv6[4];
    u32 daddr_ipv6[4];
    char src_ip[MAX_IP_STR_LEN];
    char dst_ip[MAX_IP_STR_LEN];
    u64 bytes_in;
    u64 bytes_out;
    char comm[16];
};

/* Socket bind event */
struct bind_event {
    u64 timestamp;
    u32 pid;
    u32 ppid;
    u32 uid;
    int family;
    unsigned short port;
    char addr[MAX_IP_STR_LEN];
};

/* Data transfer event (for exfiltration detection) */
struct transfer_event {
    u64 timestamp;
    u32 pid;
    u32 ppid;
    u32 uid;
    u64 bytes;
    int direction; /* 0=in, 1=out */
    char remote_ip[MAX_IP_STR_LEN];
    unsigned short remote_port;
    int protocol;
    char comm[16];
};

/* Perf output maps */
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
    __uint(max_entries, 4096);
} dns_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
    __uint(max_entries, 4096);
} net_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
    __uint(max_entries, 4096);
} bind_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
    __uint(max_entries, 4096);
} transfer_events SEC(".maps");

/* Hash for tracking connections */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(key_size, sizeof(u64));
    __uint(value_size, sizeof(u64));
    __uint(max_entries, 8192);
} conn_tracker SEC(".maps");

/* Helper: get current PID */
static __always_inline u32 get_current_pid() {
    return bpf_get_current_pid_tgid() >> 32;
}

/* Helper: get current PPID */
static __always_inline u32 get_current_ppid() {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (task && task->parent)
        return task->parent->tgid;
    return 0;
}

/* Helper: get current UID */
static __always_inline u32 get_current_uid() {
    return bpf_get_current_uid_gid() & 0xFFFFFFFF;
}

/* Helper: get current comm name */
static __always_inline void get_comm(char *buf, int buf_size) {
    bpf_probe_read_kernel(buf, buf_size, bpf_get_current_comm());
}

/* Helper: convert IPv4 to string */
static __always_inline void ipv4_to_str(u32 addr, char *buf, int buf_size) {
    u8 *bytes = (u8 *)&addr;
    __builtin_snprintf(buf, buf_size, "%d.%d.%d.%d", bytes[0], bytes[1], bytes[2], bytes[3]);
}

/* ========== socket syscall ========== */
SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter_socket_nd(struct pt_regs *regs) {
    int domain = PT_REGS_PARM1(regs);
    int type = PT_REGS_PARM2(regs);
    int protocol = PT_REGS_PARM3(regs);
    
    struct net_event event = {};
    event.timestamp = bpf_ktime_get_ns();
    event.pid = get_current_pid();
    event.ppid = get_current_ppid();
    event.uid = get_current_uid();
    event.family = domain;
    event.type = type;
    event.protocol = protocol;
    
    get_comm(event.comm, sizeof(event.comm));
    
    bpf_perf_event_output(regs, &net_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

/* ========== connect syscall ========== */
SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter_connect_nd(struct pt_regs *regs) {
    int sockfd = PT_REGS_PARM1(regs);
    struct sockaddr __user *addr = (struct sockaddr __user *)PT_REGS_PARM2(regs);
    int addrlen = PT_REGS_PARM3(regs);
    
    struct net_event event = {};
    event.timestamp = bpf_ktime_get_ns();
    event.pid = get_current_pid();
    event.ppid = get_current_ppid();
    event.uid = get_current_uid();
    
    if (addrlen == sizeof(struct sockaddr_in)) {
        struct sockaddr_in addr_in;
        bpf_probe_read_user(&addr_in, sizeof(addr_in), addr);
        event.family = AF_INET;
        event.sport = 0;
        event.dport = bpf_ntohs(addr_in.sin_port);
        event.saddr_ipv4 = 0;
        event.daddr_ipv4 = addr_in.sin_addr.s_addr;
        ipv4_to_str(event.daddr_ipv4, event.dst_ip, sizeof(event.dst_ip));
    } else if (addrlen == sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 addr_in6;
        bpf_probe_read_user(&addr_in6, sizeof(addr_in6), addr);
        event.family = AF_INET6;
        event.dport = bpf_ntohs(addr_in6.sin6_port);
    }
    
    get_comm(event.comm, sizeof(event.comm));
    
    bpf_perf_event_output(regs, &net_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

/* ========== bind syscall ========== */
SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter_bind(struct pt_regs *regs) {
    int sockfd = PT_REGS_PARM1(regs);
    struct sockaddr __user *addr = (struct sockaddr __user *)PT_REGS_PARM2(regs);
    int addrlen = PT_REGS_PARM3(regs);
    
    struct bind_event event = {};
    event.timestamp = bpf_ktime_get_ns();
    event.pid = get_current_pid();
    event.ppid = get_current_ppid();
    event.uid = get_current_uid();
    event.port = 0;
    
    if (addrlen == sizeof(struct sockaddr_in)) {
        struct sockaddr_in addr_in;
        bpf_probe_read_user(&addr_in, sizeof(addr_in), addr);
        event.family = AF_INET;
        event.port = bpf_ntohs(addr_in.sin_port);
        ipv4_to_str(addr_in.sin_addr.s_addr, event.addr, sizeof(event.addr));
    }
    
    bpf_perf_event_output(regs, &bind_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

/* ========== send/sendto syscall ========== */
SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter_send(struct pt_regs *regs) {
    int sockfd = PT_REGS_PARM1(regs);
    void __user *buf = (void __user *)PT_REGS_PARM2(regs);
    size_t len = PT_REGS_PARM3(regs);
    
    struct transfer_event event = {};
    event.timestamp = bpf_ktime_get_ns();
    event.pid = get_current_pid();
    event.ppid = get_current_ppid();
    event.uid = get_current_uid();
    event.bytes = len;
    event.direction = 1; /* outbound */
    event.protocol = 6; /* TCP default */
    
    get_comm(event.comm, sizeof(event.comm));
    
    bpf_perf_event_output(regs, &transfer_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

/* ========== recv/recvfrom syscall ========== */
SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter_recv(struct pt_regs *regs) {
    int sockfd = PT_REGS_PARM1(regs);
    void __user *buf = (void __user *)PT_REGS_PARM2(regs);
    size_t len = PT_REGS_PARM3(regs);
    
    struct transfer_event event = {};
    event.timestamp = bpf_ktime_get_ns();
    event.pid = get_current_pid();
    event.ppid = get_current_ppid();
    event.uid = get_current_uid();
    event.bytes = len;
    event.direction = 0; /* inbound */
    event.protocol = 6;
    
    get_comm(event.comm, sizeof(event.comm));
    
    bpf_perf_event_output(regs, &transfer_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

/* ========== DNS query via do_sendmsg (simplified) ========== */
/* Note: Real DNS tracing requires kernel 5.1+ with uprobe on libresolv */
SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter_sendto_dns(struct pt_regs *regs) {
    int sockfd = PT_REGS_PARM1(regs);
    
    struct dns_event event = {};
    event.timestamp = bpf_ktime_get_ns();
    event.pid = get_current_pid();
    event.ppid = get_current_ppid();
    event.uid = get_current_uid();
    event.query_type = 1; /* A record default */
    event.success = 1;
    
    /* This is a simplified placeholder - real DNS requires uprobe on libresolv */
    bpf_perf_event_output(regs, &dns_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

/* ========== kprobe on tcp_sendmsg (data exfiltration) ========== */
SEC("kprobe/tcp_sendmsg")
int kprobe_tcp_sendmsg(struct pt_regs *regs) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(regs);
    struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(regs);
    
    struct transfer_event event = {};
    event.timestamp = bpf_ktime_get_ns();
    event.pid = get_current_pid();
    event.ppid = get_current_ppid();
    event.uid = get_current_uid();
    event.direction = 1;
    event.protocol = 6;
    
    size_t len = msg ? msg->msg_iter.len : 0;
    event.bytes = len;
    
    get_comm(event.comm, sizeof(event.comm));
    
    /* Track total bytes per destination */
    u64 key = (u64)sk;
    u64 *total = bpf_map_lookup_elem(&conn_tracker, &key);
    if (total) {
        *total += len;
    } else {
        bpf_map_update_elem(&conn_tracker, &key, &len, BPF_ANY);
    }
    
    bpf_perf_event_output(regs, &transfer_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

/* ========== kprobe on tcp_recvmsg (data infiltration) ========== */
SEC("kprobe/tcp_recvmsg")
int kprobe_tcp_recvmsg(struct pt_regs *regs) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(regs);
    
    struct transfer_event event = {};
    event.timestamp = bpf_ktime_get_ns();
    event.pid = get_current_pid();
    event.ppid = get_current_ppid();
    event.uid = get_current_uid();
    event.direction = 0;
    event.protocol = 6;
    
    get_comm(event.comm, sizeof(event.comm));
    
    bpf_perf_event_output(regs, &transfer_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

static const char LICENSE[] SEC("license") = "GPL-2.0 OR BSD-3-Clause";
