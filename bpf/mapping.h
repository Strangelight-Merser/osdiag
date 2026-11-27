// Capture the ELF identity and file offset while the sampled task still owns
// this address space. The kernel can fall back to a raw IP for individual
// frames (e.g. mmap lock contention), which is explicitly unverified.
typedef struct bpf_stack_build_id build_frames[32];
struct {
    __uint(type, BPF_MAP_TYPE_STACK_TRACE);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_STACK_BUILD_ID);
    __type(key, __u32);
    __type(value, build_frames);
} user_build_stacks SEC(".maps");
