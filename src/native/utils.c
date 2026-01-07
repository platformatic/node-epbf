#include "node_bpf.h"
#include <string.h>
#include <stdio.h>

// Global reference to store the JS callback for libbpf logging
static napi_ref log_callback_ref = NULL;
static napi_env log_env = NULL;

napi_value throw_libbpf_error(napi_env env, const char* msg, int err) {
  char buffer[256];
  snprintf(buffer, sizeof(buffer), "%s: %s (errno=%d)", msg, strerror(-err), -err);
  napi_throw_error(env, NULL, buffer);
  return NULL;
}

napi_value throw_error(napi_env env, const char* msg) {
  napi_throw_error(env, NULL, msg);
  return NULL;
}

// libbpf print callback that forwards to JS
static int libbpf_print_fn(enum libbpf_print_level level, const char* format, va_list args) {
  if (log_callback_ref == NULL || log_env == NULL) {
    // Default: print to stderr
    return vfprintf(stderr, format, args);
  }

  char buffer[1024];
  int len = vsnprintf(buffer, sizeof(buffer), format, args);

  // Remove trailing newline if present
  if (len > 0 && buffer[len - 1] == '\n') {
    buffer[len - 1] = '\0';
  }

  napi_value callback;
  napi_status status = napi_get_reference_value(log_env, log_callback_ref, &callback);
  if (status != napi_ok) {
    return len;
  }

  napi_value global;
  status = napi_get_global(log_env, &global);
  if (status != napi_ok) {
    return len;
  }

  napi_value argv[2];
  napi_create_int32(log_env, (int)level, &argv[0]);
  napi_create_string_utf8(log_env, buffer, NAPI_AUTO_LENGTH, &argv[1]);

  napi_value result;
  napi_call_function(log_env, global, callback, 2, argv, &result);

  return len;
}

// Set the log callback from JavaScript
static napi_value set_log_callback(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL));

  // Clean up existing reference if any
  if (log_callback_ref != NULL) {
    napi_delete_reference(log_env, log_callback_ref);
    log_callback_ref = NULL;
  }

  if (argc == 0) {
    // Clear callback
    log_env = NULL;
    libbpf_set_print(NULL);
    napi_value undefined;
    NAPI_CALL(env, napi_get_undefined(env, &undefined));
    return undefined;
  }

  napi_valuetype type;
  NAPI_CALL(env, napi_typeof(env, argv[0], &type));

  if (type == napi_null || type == napi_undefined) {
    // Clear callback
    log_env = NULL;
    libbpf_set_print(NULL);
    napi_value undefined;
    NAPI_CALL(env, napi_get_undefined(env, &undefined));
    return undefined;
  }

  if (type != napi_function) {
    return throw_error(env, "Callback must be a function");
  }

  NAPI_CALL(env, napi_create_reference(env, argv[0], 1, &log_callback_ref));
  log_env = env;
  libbpf_set_print(libbpf_print_fn);

  napi_value undefined;
  NAPI_CALL(env, napi_get_undefined(env, &undefined));
  return undefined;
}

// Set strict mode for libbpf
static napi_value set_strict_mode(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL));

  if (argc < 1) {
    return throw_error(env, "Mode argument required");
  }

  uint32_t mode;
  NAPI_CALL(env, napi_get_value_uint32(env, argv[0], &mode));

  int ret = libbpf_set_strict_mode(mode);
  if (ret < 0) {
    return throw_libbpf_error(env, "Failed to set strict mode", ret);
  }

  napi_value undefined;
  NAPI_CALL(env, napi_get_undefined(env, &undefined));
  return undefined;
}

// Get libbpf version
static napi_value get_libbpf_version(napi_env env, napi_callback_info info) {
  (void)info;

  const char* version = libbpf_version_string();
  napi_value result;
  NAPI_CALL(env, napi_create_string_utf8(env, version, NAPI_AUTO_LENGTH, &result));
  return result;
}

// Check if BPF program type is supported
static napi_value probe_prog_type(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL));

  if (argc < 1) {
    return throw_error(env, "Program type argument required");
  }

  uint32_t prog_type;
  NAPI_CALL(env, napi_get_value_uint32(env, argv[0], &prog_type));

  bool supported = libbpf_probe_bpf_prog_type((enum bpf_prog_type)prog_type, NULL);

  napi_value result;
  NAPI_CALL(env, napi_get_boolean(env, supported, &result));
  return result;
}

// Check if BPF map type is supported
static napi_value probe_map_type(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL));

  if (argc < 1) {
    return throw_error(env, "Map type argument required");
  }

  uint32_t map_type;
  NAPI_CALL(env, napi_get_value_uint32(env, argv[0], &map_type));

  bool supported = libbpf_probe_bpf_map_type((enum bpf_map_type)map_type, NULL);

  napi_value result;
  NAPI_CALL(env, napi_get_boolean(env, supported, &result));
  return result;
}

napi_value utils_init(napi_env env, napi_value exports) {
  napi_property_descriptor props[] = {
    { "setLogCallback", NULL, set_log_callback, NULL, NULL, NULL, napi_default, NULL },
    { "setStrictMode", NULL, set_strict_mode, NULL, NULL, NULL, napi_default, NULL },
    { "getLibbpfVersion", NULL, get_libbpf_version, NULL, NULL, NULL, napi_default, NULL },
    { "probeProgType", NULL, probe_prog_type, NULL, NULL, NULL, napi_default, NULL },
    { "probeMapType", NULL, probe_map_type, NULL, NULL, NULL, napi_default, NULL },
  };

  NAPI_CALL(env, napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]), props));

  return exports;
}
