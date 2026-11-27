package collect

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -cc clang -type counters sched ../../bpf/sched.bpf.c -- -Werror -O2 -g -I../../build
