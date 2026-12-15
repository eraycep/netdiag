#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define TCP_ESTABLISHED 1
#define TCP_CLOSE 7
#define IPPROTO_TCP 6

const volatile pid_t target_tgid = 0;

struct connect_start {
    __u64 ts;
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
    __uint(max_entries, 7);
    __type(key, __u32);
    __type(value, __u64);
} tcp_connect_latency_buckets SEC(".maps");

static int trace_connect(struct sock *sk)
{
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    struct connect_start start = {};

    if (target_tgid && tgid != target_tgid)
        return 0;

    start.ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&tcp_connect_starts, &sk, &start, 0);
    return 0;
}

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(tcp_v4_connect, struct sock *sk)
{
    return trace_connect(sk);
}

SEC("kprobe/tcp_v6_connect")
int BPF_KPROBE(tcp_v6_connect, struct sock *sk)
{
    return trace_connect(sk);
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
