/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define CONNECT_V4 0
#define CONNECT_V6 1

#define TCP_ESTABLISHED 1
#define TCP_CLOSE 7
#define IPPROTO_TCP 6

const volatile pid_t target_tgid = 0;

struct connect_start {
    __u64 ts;
};

struct connect_call_key {
    __u64 pid_tgid;
    __u64 probe;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct sock *);
    __type(value, struct connect_start);
} tcp_connect_starts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} tcp_connect_failed SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} tcp_connect_failed_immediate SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct connect_call_key);
    __type(value, struct sock *);
} tcp_connect_calls SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 7);
    __type(key, __u32);
    __type(value, __u64);
} tcp_connect_latency_buckets SEC(".maps");

static int trace_connect(struct sock *sk, __u64 probe)
{
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    struct connect_start start = {};

    if (target_tgid && tgid != target_tgid)
        return 0;

    struct connect_call_key call = {
        .pid_tgid = bpf_get_current_pid_tgid(),
        .probe = probe,
    };
    bpf_map_update_elem(&tcp_connect_calls, &call, &sk, BPF_ANY);

    start.ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&tcp_connect_starts, &sk, &start, 0);
    return 0;
}

static __always_inline int trace_connect_return(int ret, __u64 probe)
{
    struct connect_call_key call = {
        .pid_tgid = bpf_get_current_pid_tgid(),
        .probe = probe,
    };

    struct sock **saved = bpf_map_lookup_elem(&tcp_connect_calls, &call);

    if (saved) {
        struct sock *sk = *saved;

        if (ret < 0)
            bpf_map_delete_elem(&tcp_connect_starts, &sk);

        bpf_map_delete_elem(&tcp_connect_calls, &call);
    }

    u32 tgid = bpf_get_current_pid_tgid() >> 32;

    if (target_tgid && target_tgid != tgid)
        return 0;

    if (ret >= 0)
        return 0;

    __u32 key = 0;
    __u64 *count = bpf_map_lookup_elem(&tcp_connect_failed_immediate, &key);

    if (count)
        __sync_fetch_and_add(count, 1);

    return 0;
}

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(tcp_v4_connect, struct sock *sk)
{
    return trace_connect(sk, CONNECT_V4);
}

SEC("kprobe/tcp_v6_connect")
int BPF_KPROBE(tcp_v6_connect, struct sock *sk)
{
    return trace_connect(sk, CONNECT_V6);
}

SEC("kretprobe/tcp_v4_connect")
int BPF_KRETPROBE(tcp_v4_connect_return, int ret)
{
    return trace_connect_return(ret, CONNECT_V4);
}

SEC("kretprobe/tcp_v6_connect")
int BPF_KRETPROBE(tcp_v6_connect_return, int ret)
{
    return trace_connect_return(ret, CONNECT_V6);
}

static __always_inline __u32 connect_latency_bucket(__u64 delta_us) 
{
    if (delta_us < 1000)
            return 0;
    if (delta_us < 5000)
            return 1;
    if (delta_us < 10000)
            return 2;
    if (delta_us < 50000)
            return 3;
    if (delta_us < 100000)
            return 4;
    if (delta_us < 500000)
            return 5;
    return 6;
}

SEC("tracepoint/sock/inet_sock_set_state")
int handle_set_state(struct trace_event_raw_inet_sock_set_state *ctx)
{
    struct sock *sk = (struct sock *)ctx->skaddr;

    if (ctx->protocol != IPPROTO_TCP)
        return 0;

    if (ctx->newstate == TCP_CLOSE) {
        struct connect_start *start = bpf_map_lookup_elem(&tcp_connect_starts, &sk);

        if (start) {
            __u32 key = 0;
            __u64 *count = bpf_map_lookup_elem(&tcp_connect_failed, &key);

            if (count)
                __sync_fetch_and_add(count, 1);

            bpf_map_delete_elem(&tcp_connect_starts, &sk);
        }
        return 0;
    }

    if (ctx->newstate != TCP_ESTABLISHED)
        return 0;

    struct connect_start *start = bpf_map_lookup_elem(&tcp_connect_starts, &sk);
    if (!start)
        return 0;

    __u64 delta_us = (bpf_ktime_get_ns() - start->ts) / 1000;
    __u32 bucket = connect_latency_bucket(delta_us);

    __u64 *count = bpf_map_lookup_elem(&tcp_connect_latency_buckets, &bucket);
    if (count) {
        __sync_fetch_and_add(count, 1);
    }

    bpf_map_delete_elem(&tcp_connect_starts, &sk);
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
