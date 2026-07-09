/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
 * WARDEN - eBPF Syscall Tracer
 * Traces: openat, execve, connect, socket, write, read, unlink, rename
 */

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/net.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

/* Max number of arguments to capture */
#define MAX_ARGS 12
/* Buffer size for string arguments */
#define MAX_STRING_LEN 256

/* Struct for syscalls with filename arguments */
struct openat_event {
    u64 timestamp;
    u32 pid;
    u32 ppid;
    u32 uid;
    char cwd[MAX_STRING_LEN];
    char filename[MAX_STRING_LEN];
    int flags;
    mode_t mode;
};

/* Struct for execve */
struct execve_event {
    u64 timestamp;
    u32 pid;
    u32 ppid;
    u32 uid;
    char filename[MAX_STRING_LEN];
    char args[MAX_ARGS][MAX_STRING_LEN];
    u32 arg_count;
};

/* Struct for network connect */
struct connect_event {
    u64 timestamp;
    u32 pid;
    u32 ppid;
    u32 uid;
    int family;
    unsigned short sport;
    unsigned short dport;
    u32 daddr_ipv4;
    u32 daddr_ipv6[4];
    char remote_ip[MAX_STRING_LEN];
};

/* Struct for socket creation */
struct socket_event {
    u64 timestamp;
    u32 pid;
    u32 ppid;
    u32 uid;
    int family;
    int type;
    int protocol;
    int sock_fd;
};

/* Struct for generic write (file integrity) */
struct write_event {
    u64 timestamp;
    u32 pid;
    u32 ppid;
    u32 uid;
    char filename[MAX_STRING_LEN];
    char data[128];
    u64 bytes_written;
};

/* Perf output buffers */
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
    __uint(max_entries, 4096);
} openat_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
    __uint(max_entries, 4096);
} execve_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
    __uint(max_entries, 4096);
} connect_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
    __uint(max_entries, 4096);
} socket_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
    __uint(max_entries, 4096);
} write_events SEC(".maps");

/* Storage for capturing string args across enter/exit */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(key_size, sizeof(u64));
    __uint(value_size, MAX_STRING_LEN);
    __uint(max_entries, 1024);
} string_storage SEC(".maps");

/* Helper to get current task's PID */
static __always_inline u32 get_current_pid() {
    return bpf_get_current_pid_tgid() >> 32;
}

/* Helper to get current task's PPID */
static __always_inline u32 get_current_ppid() {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (task)
        return task->parent->tgid;
    return 0;
}

/* Helper to get current task's UID */
static __always_inline u32 get_current_uid() {
    return bpf_get_current_uid_gid() & 0xFFFFFFFF;
}

/* Helper to get current working directory */
static __always_inline void get_current_cwd(char *buf, int buf_size) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct fs_struct *fs;
    struct path pwd;
    
    if (task) {
        fs = task->fs;
        if (fs) {
            pwd = fs->pwd;
            bpf_d_path(&pwd, buf, buf_size);
        }
    }
}

/* ========== openat ========== */
SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter_openat(struct pt_regs *regs) {
    int dfd = PT_REGS_PARM1(regs);
    const char __user *filename = (const char __user *)PT_REGS_PARM2(regs);
    int flags = PT_REGS_PARM3(regs);
    mode_t mode = (mode_t)PT_REGS_PARM4(regs);
    
    char buf[MAX_STRING_LEN];
    bpf_probe_read_user_str(buf, sizeof(buf), filename);
    
    struct openat_event event = {};
    event.timestamp = bpf_ktime_get_ns();
    event.pid = get_current_pid();
    event.ppid = get_current_ppid();
    event.uid = get_current_uid();
    event.flags = flags;
    event.mode = mode;
    
    bpf_probe_read_kernel(event.filename, sizeof(event.filename), buf);
    
    char cwd_buf[MAX_STRING_LEN];
    get_current_cwd(cwd_buf, sizeof(cwd_buf));
    bpf_probe_read_kernel(event.cwd, sizeof(event.cwd), cwd_buf);
    
    bpf_perf_event_output(regs, &openat_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

/* ========== execve ========== */
SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter_execve(struct pt_regs *regs) {
    const char __user *filename = (const char __user *)PT_REGS_PARM1(regs);
    const char __user *const __user *argv = (const char __user *const __user *)PT_REGS_PARM2(regs);
    
    char buf[MAX_STRING_LEN];
    bpf_probe_read_user_str(buf, sizeof(buf), filename);
    
    struct execve_event event = {};
    event.timestamp = bpf_ktime_get_ns();
    event.pid = get_current_pid();
    event.ppid = get_current_ppid();
    event.uid = get_current_uid();
    bpf_probe_read_kernel(event.filename, sizeof(event.filename), buf);
    
    /* Read command line arguments */
    unsigned int arg_idx = 0;
    for (int i = 0; i < MAX_ARGS && arg_idx < MAX_ARGS; i++) {
        const char __user *arg_ptr;
        if (bpf_probe_read_user(&arg_ptr, sizeof(arg_ptr), (void *)(argv + i)) == 0) {
            if (arg_ptr) {
                char arg_buf[MAX_STRING_LEN];
                bpf_probe_read_user_str(arg_buf, sizeof(arg_buf), arg_ptr);
                bpf_probe_read_kernel(event.args[arg_idx], MAX_STRING_LEN, arg_buf);
                arg_idx++;
            }
        }
    }
    event.arg_count = arg_idx;
    
    bpf_perf_event_output(regs, &execve_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

/* ========== connect ========== */
SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter_connect(struct pt_regs *regs) {
    int sockfd = PT_REGS_PARM1(regs);
    struct sockaddr __user *addr = (struct sockaddr __user *)PT_REGS_PARM2(regs);
    int addrlen = PT_REGS_PARM3(regs);
    
    struct connect_event event = {};
    event.timestamp = bpf_ktime_get_ns();
    event.pid = get_current_pid();
    event.ppid = get_current_ppid();
    event.uid = get_current_uid();
    event.sport = 0;
    
    /* Read socket address */
    struct sockaddr_in addr_in;
    struct sockaddr_in6 addr_in6;
    
    if (addrlen == sizeof(struct sockaddr_in)) {
        bpf_probe_read_user(&addr_in, sizeof(addr_in), addr);
        event.family = AF_INET;
        event.dport = bpf_ntohs(addr_in.sin_port);
        event.daddr_ipv4 = addr_in.sin_addr.s_addr;
    } else if (addrlen == sizeof(struct sockaddr_in6)) {
        bpf_probe_read_user(&addr_in6, sizeof(addr_in6), addr);
        event.family = AF_INET6;
        event.dport = bpf_ntohs(addr_in6.sin6_port);
        for (int i = 0; i < 4; i++) {
            event.daddr_ipv6[i] = addr_in6.sin6_addr.s6_addr32[i];
        }
    }
    
    /* Format remote IP as string */
    if (event.family == AF_INET) {
        u8 *ip_bytes = (u8 *)&event.daddr_ipv4;
        event.remote_ip[0] = '\0';
    }
    
    bpf_perf_event_output(regs, &connect_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

/* ========== socket ========== */
SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter_socket(struct pt_regs *regs) {
    int domain = PT_REGS_PARM1(regs);
    int type = PT_REGS_PARM2(regs);
    int protocol = PT_REGS_PARM3(regs);
    
    struct socket_event event = {};
    event.timestamp = bpf_ktime_get_ns();
    event.pid = get_current_pid();
    event.ppid = get_current_ppid();
    event.uid = get_current_uid();
    event.family = domain;
    event.type = type;
    event.protocol = protocol;
    
    bpf_perf_event_output(regs, &socket_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

/* ========== write to sensitive files ========== */
SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter_write(struct pt_regs *regs) {
    unsigned int fd = PT_REGS_PARM1(regs);
    const char __user *buf = (const char __user *)PT_REGS_PARM2(regs);
    size_t count = PT_REGS_PARM3(regs);
    
    /* Only capture first 128 bytes */
    size_t to_read = count < 128 ? count : 128;
    char data[128];
    bpf_probe_read_user(data, to_read, buf);
    
    struct write_event event = {};
    event.timestamp = bpf_ktime_get_ns();
    event.pid = get_current_pid();
    event.ppid = get_current_ppid();
    event.uid = get_current_uid();
    event.bytes_written = count;
    bpf_probe_read_kernel(event.data, sizeof(event.data), data);
    
    /* Get filename from fd - simplified, real impl would use fdlookup */
    event.filename[0] = '\0';
    
    bpf_perf_event_output(regs, &write_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

/* ========== unlink (file deletion) ========== */
SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter_unlink(struct pt_regs *regs) {
    int dfd = PT_REGS_PARM1(regs);
    const char __user *pathname = (const char __user *)PT_REGS_PARM2(regs);
    
    char buf[MAX_STRING_LEN];
    bpf_probe_read_user_str(buf, sizeof(buf), pathname);
    
    struct openat_event event = {};
    event.timestamp = bpf_ktime_get_ns();
    event.pid = get_current_pid();
    event.ppid = get_current_ppid();
    event.uid = get_current_uid();
    bpf_probe_read_kernel(event.filename, sizeof(event.filename), buf);
    event.cwd[0] = '\0';
    
    bpf_perf_event_output(regs, &openat_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

/* ========== rename ========== */
SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter_rename(struct pt_regs *regs) {
    const char __user *oldpath = (const char __user *)PT_REGS_PARM1(regs);
    const char __user *newpath = (const char __user *)PT_REGS_PARM2(regs);
    
    char old_buf[MAX_STRING_LEN];
    char new_buf[MAX_STRING_LEN];
    bpf_probe_read_user_str(old_buf, sizeof(old_buf), oldpath);
    bpf_probe_read_user_str(new_buf, sizeof(new_buf), newpath);
    
    struct openat_event event = {};
    event.timestamp = bpf_ktime_get_ns();
    event.pid = get_current_pid();
    event.ppid = get_current_ppid();
    event.uid = get_current_uid();
    bpf_probe_read_kernel(event.filename, sizeof(event.filename), old_buf);
    event.cwd[0] = '\0';
    
    bpf_perf_event_output(regs, &openat_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    
    return 0;
}

static const char LICENSE[] SEC("license") = "GPL-2.0 OR BSD-3-Clause";
