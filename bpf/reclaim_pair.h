// One slot per selected TID. A duplicate begin invalidates the old boundary.
static inline int reclaim_begin(__u64 *slot, __u64 now)
{
    int overwritten = *slot != 0;
    *slot = now;
    return overwritten;
}
static inline __u64 reclaim_end(__u64 *slot)
{
    __u64 start = *slot;
    *slot = 0;
    return start;
}
