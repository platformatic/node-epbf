#include "node_bpf.h"

static napi_value init(napi_env env, napi_value exports) {
  // Initialize utility functions
  utils_init(env, exports);

  // Initialize BPF Object class
  bpf_object_init(env, exports);

  // Initialize BPF Map class
  bpf_map_init(env, exports);

  // Initialize BPF Link class
  bpf_link_init(env, exports);

  // Initialize BPF Program class
  bpf_program_init(env, exports);

  // Initialize Ring Buffer functions
  ring_buffer_init(env, exports);

  // Add constants for map types
  napi_value map_types;
  NAPI_CALL(env, napi_create_object(env, &map_types));

  napi_value val;
  #define ADD_MAP_TYPE(name) \
    NAPI_CALL(env, napi_create_uint32(env, BPF_MAP_TYPE_##name, &val)); \
    NAPI_CALL(env, napi_set_named_property(env, map_types, #name, val))

  ADD_MAP_TYPE(HASH);
  ADD_MAP_TYPE(ARRAY);
  ADD_MAP_TYPE(PROG_ARRAY);
  ADD_MAP_TYPE(PERF_EVENT_ARRAY);
  ADD_MAP_TYPE(PERCPU_HASH);
  ADD_MAP_TYPE(PERCPU_ARRAY);
  ADD_MAP_TYPE(STACK_TRACE);
  ADD_MAP_TYPE(CGROUP_ARRAY);
  ADD_MAP_TYPE(LRU_HASH);
  ADD_MAP_TYPE(LRU_PERCPU_HASH);
  ADD_MAP_TYPE(LPM_TRIE);
  ADD_MAP_TYPE(ARRAY_OF_MAPS);
  ADD_MAP_TYPE(HASH_OF_MAPS);
  ADD_MAP_TYPE(DEVMAP);
  ADD_MAP_TYPE(SOCKMAP);
  ADD_MAP_TYPE(CPUMAP);
  ADD_MAP_TYPE(XSKMAP);
  ADD_MAP_TYPE(SOCKHASH);
  ADD_MAP_TYPE(CGROUP_STORAGE);
  ADD_MAP_TYPE(REUSEPORT_SOCKARRAY);
  ADD_MAP_TYPE(PERCPU_CGROUP_STORAGE);
  ADD_MAP_TYPE(QUEUE);
  ADD_MAP_TYPE(STACK);
  ADD_MAP_TYPE(SK_STORAGE);
  ADD_MAP_TYPE(DEVMAP_HASH);
  ADD_MAP_TYPE(STRUCT_OPS);
  ADD_MAP_TYPE(RINGBUF);
  ADD_MAP_TYPE(INODE_STORAGE);
  ADD_MAP_TYPE(TASK_STORAGE);
  ADD_MAP_TYPE(BLOOM_FILTER);
  #undef ADD_MAP_TYPE

  NAPI_CALL(env, napi_set_named_property(env, exports, "MapType", map_types));

  // Add constants for program types
  napi_value prog_types;
  NAPI_CALL(env, napi_create_object(env, &prog_types));

  #define ADD_PROG_TYPE(name) \
    NAPI_CALL(env, napi_create_uint32(env, BPF_PROG_TYPE_##name, &val)); \
    NAPI_CALL(env, napi_set_named_property(env, prog_types, #name, val))

  ADD_PROG_TYPE(UNSPEC);
  ADD_PROG_TYPE(SOCKET_FILTER);
  ADD_PROG_TYPE(KPROBE);
  ADD_PROG_TYPE(SCHED_CLS);
  ADD_PROG_TYPE(SCHED_ACT);
  ADD_PROG_TYPE(TRACEPOINT);
  ADD_PROG_TYPE(XDP);
  ADD_PROG_TYPE(PERF_EVENT);
  ADD_PROG_TYPE(CGROUP_SKB);
  ADD_PROG_TYPE(CGROUP_SOCK);
  ADD_PROG_TYPE(LWT_IN);
  ADD_PROG_TYPE(LWT_OUT);
  ADD_PROG_TYPE(LWT_XMIT);
  ADD_PROG_TYPE(SOCK_OPS);
  ADD_PROG_TYPE(SK_SKB);
  ADD_PROG_TYPE(CGROUP_DEVICE);
  ADD_PROG_TYPE(SK_MSG);
  ADD_PROG_TYPE(RAW_TRACEPOINT);
  ADD_PROG_TYPE(CGROUP_SOCK_ADDR);
  ADD_PROG_TYPE(LWT_SEG6LOCAL);
  ADD_PROG_TYPE(LIRC_MODE2);
  ADD_PROG_TYPE(SK_REUSEPORT);
  ADD_PROG_TYPE(FLOW_DISSECTOR);
  ADD_PROG_TYPE(CGROUP_SYSCTL);
  ADD_PROG_TYPE(RAW_TRACEPOINT_WRITABLE);
  ADD_PROG_TYPE(CGROUP_SOCKOPT);
  ADD_PROG_TYPE(TRACING);
  ADD_PROG_TYPE(STRUCT_OPS);
  ADD_PROG_TYPE(EXT);
  ADD_PROG_TYPE(LSM);
  ADD_PROG_TYPE(SK_LOOKUP);
  ADD_PROG_TYPE(SYSCALL);
  #undef ADD_PROG_TYPE

  NAPI_CALL(env, napi_set_named_property(env, exports, "ProgType", prog_types));

  // Add constants for map update flags
  napi_value update_flags;
  NAPI_CALL(env, napi_create_object(env, &update_flags));

  NAPI_CALL(env, napi_create_uint32(env, BPF_ANY, &val));
  NAPI_CALL(env, napi_set_named_property(env, update_flags, "ANY", val));
  NAPI_CALL(env, napi_create_uint32(env, BPF_NOEXIST, &val));
  NAPI_CALL(env, napi_set_named_property(env, update_flags, "NOEXIST", val));
  NAPI_CALL(env, napi_create_uint32(env, BPF_EXIST, &val));
  NAPI_CALL(env, napi_set_named_property(env, update_flags, "EXIST", val));

  NAPI_CALL(env, napi_set_named_property(env, exports, "UpdateFlags", update_flags));

  // Add constants for attach types
  napi_value attach_types;
  NAPI_CALL(env, napi_create_object(env, &attach_types));

  #define ADD_ATTACH_TYPE(name) \
    NAPI_CALL(env, napi_create_uint32(env, BPF_##name, &val)); \
    NAPI_CALL(env, napi_set_named_property(env, attach_types, #name, val))

  ADD_ATTACH_TYPE(CGROUP_INET_INGRESS);
  ADD_ATTACH_TYPE(CGROUP_INET_EGRESS);
  ADD_ATTACH_TYPE(CGROUP_INET_SOCK_CREATE);
  ADD_ATTACH_TYPE(CGROUP_SOCK_OPS);
  ADD_ATTACH_TYPE(SK_SKB_STREAM_PARSER);
  ADD_ATTACH_TYPE(SK_SKB_STREAM_VERDICT);
  ADD_ATTACH_TYPE(CGROUP_DEVICE);
  ADD_ATTACH_TYPE(SK_MSG_VERDICT);
  ADD_ATTACH_TYPE(CGROUP_INET4_BIND);
  ADD_ATTACH_TYPE(CGROUP_INET6_BIND);
  ADD_ATTACH_TYPE(CGROUP_INET4_CONNECT);
  ADD_ATTACH_TYPE(CGROUP_INET6_CONNECT);
  ADD_ATTACH_TYPE(CGROUP_INET4_POST_BIND);
  ADD_ATTACH_TYPE(CGROUP_INET6_POST_BIND);
  ADD_ATTACH_TYPE(CGROUP_UDP4_SENDMSG);
  ADD_ATTACH_TYPE(CGROUP_UDP6_SENDMSG);
  ADD_ATTACH_TYPE(LIRC_MODE2);
  ADD_ATTACH_TYPE(FLOW_DISSECTOR);
  ADD_ATTACH_TYPE(CGROUP_SYSCTL);
  ADD_ATTACH_TYPE(CGROUP_UDP4_RECVMSG);
  ADD_ATTACH_TYPE(CGROUP_UDP6_RECVMSG);
  ADD_ATTACH_TYPE(CGROUP_GETSOCKOPT);
  ADD_ATTACH_TYPE(CGROUP_SETSOCKOPT);
  ADD_ATTACH_TYPE(TRACE_RAW_TP);
  ADD_ATTACH_TYPE(TRACE_FENTRY);
  ADD_ATTACH_TYPE(TRACE_FEXIT);
  ADD_ATTACH_TYPE(MODIFY_RETURN);
  ADD_ATTACH_TYPE(LSM_MAC);
  ADD_ATTACH_TYPE(TRACE_ITER);
  ADD_ATTACH_TYPE(CGROUP_INET4_GETPEERNAME);
  ADD_ATTACH_TYPE(CGROUP_INET6_GETPEERNAME);
  ADD_ATTACH_TYPE(CGROUP_INET4_GETSOCKNAME);
  ADD_ATTACH_TYPE(CGROUP_INET6_GETSOCKNAME);
  ADD_ATTACH_TYPE(XDP_DEVMAP);
  ADD_ATTACH_TYPE(CGROUP_INET_SOCK_RELEASE);
  ADD_ATTACH_TYPE(XDP_CPUMAP);
  ADD_ATTACH_TYPE(SK_LOOKUP);
  ADD_ATTACH_TYPE(XDP);
  #undef ADD_ATTACH_TYPE

  NAPI_CALL(env, napi_set_named_property(env, exports, "AttachType", attach_types));

  // Add libbpf strict mode constants
  napi_value strict_modes;
  NAPI_CALL(env, napi_create_object(env, &strict_modes));

  NAPI_CALL(env, napi_create_uint32(env, LIBBPF_STRICT_NONE, &val));
  NAPI_CALL(env, napi_set_named_property(env, strict_modes, "NONE", val));
  NAPI_CALL(env, napi_create_uint32(env, LIBBPF_STRICT_ALL, &val));
  NAPI_CALL(env, napi_set_named_property(env, strict_modes, "ALL", val));
  NAPI_CALL(env, napi_create_uint32(env, LIBBPF_STRICT_CLEAN_PTRS, &val));
  NAPI_CALL(env, napi_set_named_property(env, strict_modes, "CLEAN_PTRS", val));
  NAPI_CALL(env, napi_create_uint32(env, LIBBPF_STRICT_DIRECT_ERRS, &val));
  NAPI_CALL(env, napi_set_named_property(env, strict_modes, "DIRECT_ERRS", val));
  NAPI_CALL(env, napi_create_uint32(env, LIBBPF_STRICT_SEC_NAME, &val));
  NAPI_CALL(env, napi_set_named_property(env, strict_modes, "SEC_NAME", val));
  NAPI_CALL(env, napi_create_uint32(env, LIBBPF_STRICT_NO_OBJECT_LIST, &val));
  NAPI_CALL(env, napi_set_named_property(env, strict_modes, "NO_OBJECT_LIST", val));
  NAPI_CALL(env, napi_create_uint32(env, LIBBPF_STRICT_AUTO_RLIMIT_MEMLOCK, &val));
  NAPI_CALL(env, napi_set_named_property(env, strict_modes, "AUTO_RLIMIT_MEMLOCK", val));
  NAPI_CALL(env, napi_create_uint32(env, LIBBPF_STRICT_MAP_DEFINITIONS, &val));
  NAPI_CALL(env, napi_set_named_property(env, strict_modes, "MAP_DEFINITIONS", val));

  NAPI_CALL(env, napi_set_named_property(env, exports, "StrictMode", strict_modes));

  return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, init)
