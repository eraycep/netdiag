package ebpfcollector

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -go-package ebpfcollector tcpRetransmit ../../bpf/tcp_retransmit.bpf.c -- -O2 -g -Wall
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -go-package ebpfcollector tcpConnect ../../bpf/tcp_connect.bpf.c -- -O2 -g -Wall -D__TARGET_ARCH_x86
