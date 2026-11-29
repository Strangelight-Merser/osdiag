# Some counters are inapplicable (null) for a given scope.
def quality_ok($extra):
  (["sched","block","syscall","futex","reclaim","collector"] + $extra
    - [.data_quality[]?.scope] | length == 0)
  and all(.data_quality[] | select(.scope != "stack");
    .status == "ok" and (.lost_events // 0) == 0 and (.map_full // 0) == 0
    and (.missing_pair // 0) == 0 and (.late_events // 0) == 0 and (.read_err // 0) == 0
    and (if .scope == "cfs_throttle" then
           [.lost_events,.map_full,.missing_pair,.late_events] == [0,0,0,0]
         else true end))
  and all((.reasons // [])[]; . as $reason |
    ["quality_unavailable","lost_events","map_full","missing_pair","late_events",
     "block_read_err","invalid_data_quality","cgroup_unverified","cpu_accounting_unverified"]
    | index($reason) == null);
