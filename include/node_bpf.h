#ifndef NODE_BPF_H
#define NODE_BPF_H

#include <node_api.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <stdbool.h>
#include <errno.h>

// Error handling utilities
napi_value throw_libbpf_error(napi_env env, const char* msg, int err);
napi_value throw_error(napi_env env, const char* msg);

// Helper macros for N-API calls
#define NAPI_CALL(env, call)                                      \
  do {                                                            \
    napi_status status = (call);                                  \
    if (status != napi_ok) {                                      \
      const napi_extended_error_info* error_info = NULL;          \
      napi_get_last_error_info((env), &error_info);               \
      const char* err_message = error_info->error_message;        \
      bool is_pending;                                            \
      napi_is_exception_pending((env), &is_pending);              \
      if (!is_pending) {                                          \
        const char* message = (err_message == NULL)               \
            ? "empty error message"                               \
            : err_message;                                        \
        napi_throw_error((env), NULL, message);                   \
      }                                                           \
      return NULL;                                                \
    }                                                             \
  } while(0)

#define NAPI_CALL_RETURN_VOID(env, call)                          \
  do {                                                            \
    napi_status status = (call);                                  \
    if (status != napi_ok) {                                      \
      const napi_extended_error_info* error_info = NULL;          \
      napi_get_last_error_info((env), &error_info);               \
      const char* err_message = error_info->error_message;        \
      bool is_pending;                                            \
      napi_is_exception_pending((env), &is_pending);              \
      if (!is_pending) {                                          \
        const char* message = (err_message == NULL)               \
            ? "empty error message"                               \
            : err_message;                                        \
        napi_throw_error((env), NULL, message);                   \
      }                                                           \
      return;                                                     \
    }                                                             \
  } while(0)

// BPF Object external references
typedef struct {
  struct bpf_object* obj;
  bool loaded;
} bpf_object_wrap_t;

napi_value bpf_object_init(napi_env env, napi_value exports);

// BPF Map external references
typedef struct {
  struct bpf_map* map;
  int fd;
  __u32 key_size;
  __u32 value_size;
  __u32 max_entries;
  enum bpf_map_type type;
} bpf_map_wrap_t;

napi_value bpf_map_init(napi_env env, napi_value exports);
napi_value create_map_from_bpf_map(napi_env env, struct bpf_map* map);

// BPF Link external references
typedef struct {
  struct bpf_link* link;
  int fd;
} bpf_link_wrap_t;

napi_value bpf_link_init(napi_env env, napi_value exports);
napi_value create_link_from_bpf_link(napi_env env, struct bpf_link* link);

// BPF Program external references
typedef struct {
  struct bpf_program* prog;
  int fd;
  char name[64];
} bpf_program_wrap_t;

napi_value bpf_program_init(napi_env env, napi_value exports);
napi_value create_program_from_bpf_program(napi_env env, struct bpf_program* prog);

// Utility functions
napi_value utils_init(napi_env env, napi_value exports);

// Ring buffer external references
napi_value ring_buffer_init(napi_env env, napi_value exports);

#endif // NODE_BPF_H
