#include "node_bpf.h"
#include <string.h>
#include <stdlib.h>
#include <net/if.h>

// Constructor reference for BpfProgram class
static napi_ref bpf_program_constructor_ref = NULL;

// Release callback for BpfProgram instance
static void napi_bpf_program_release(napi_env env, void* finalize_data, void* finalize_hint) {
  (void)env;
  (void)finalize_hint;

  bpf_program_wrap_t* wrap = (bpf_program_wrap_t*)finalize_data;
  if (wrap != NULL) {
    free(wrap);
  }
}

// Get wrapped BpfProgram from JS this
static bpf_program_wrap_t* napi_bpf_program_unwrap(napi_env env, napi_value js_this) {
  void* data;
  napi_status status = napi_unwrap(env, js_this, &data);
  if (status != napi_ok) {
    return NULL;
  }
  return (bpf_program_wrap_t*)data;
}

// Create a JS BpfProgram from a native bpf_program pointer
napi_value create_program_from_bpf_program(napi_env env, struct bpf_program* prog) {
  if (prog == NULL) {
    napi_value null_val;
    napi_get_null(env, &null_val);
    return null_val;
  }

  bpf_program_wrap_t* wrap = malloc(sizeof(bpf_program_wrap_t));
  if (wrap == NULL) {
    throw_error(env, "Failed to allocate program wrapper");
    return NULL;
  }

  wrap->prog = prog;
  wrap->fd = bpf_program__fd(prog);

  const char* name = bpf_program__name(prog);
  if (name != NULL) {
    strncpy(wrap->name, name, sizeof(wrap->name) - 1);
    wrap->name[sizeof(wrap->name) - 1] = '\0';
  } else {
    wrap->name[0] = '\0';
  }

  napi_value constructor;
  NAPI_CALL(env, napi_get_reference_value(env, bpf_program_constructor_ref, &constructor));

  napi_value instance;
  NAPI_CALL(env, napi_new_instance(env, constructor, 0, NULL, &instance));

  NAPI_CALL(env, napi_wrap(env, instance, wrap, napi_bpf_program_release, NULL, NULL));

  return instance;
}

// BpfProgram.prototype.attach(): BpfLink
static napi_value napi_bpf_program_attach(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_program_wrap_t* wrap = napi_bpf_program_unwrap(env, js_this);
  if (wrap == NULL || wrap->prog == NULL) {
    return throw_error(env, "BpfProgram is invalid");
  }

  struct bpf_link* link = bpf_program__attach(wrap->prog);
  if (link == NULL) {
    return throw_libbpf_error(env, "Failed to attach program", -errno);
  }

  return create_link_from_bpf_link(env, link);
}

// BpfProgram.prototype.attachKprobe(funcName: string, retprobe?: boolean): BpfLink
static napi_value napi_bpf_program_attach_kprobe(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2];
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &js_this, NULL));

  if (argc < 1) {
    return throw_error(env, "Function name required");
  }

  bpf_program_wrap_t* wrap = napi_bpf_program_unwrap(env, js_this);
  if (wrap == NULL || wrap->prog == NULL) {
    return throw_error(env, "BpfProgram is invalid");
  }

  size_t name_len;
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], NULL, 0, &name_len));
  char* func_name = malloc(name_len + 1);
  if (func_name == NULL) {
    return throw_error(env, "Failed to allocate memory");
  }
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], func_name, name_len + 1, &name_len));

  bool retprobe = false;
  if (argc >= 2) {
    napi_valuetype type;
    NAPI_CALL(env, napi_typeof(env, argv[1], &type));
    if (type == napi_boolean) {
      NAPI_CALL(env, napi_get_value_bool(env, argv[1], &retprobe));
    }
  }

  struct bpf_link* link = bpf_program__attach_kprobe(wrap->prog, retprobe, func_name);
  free(func_name);

  if (link == NULL) {
    return throw_libbpf_error(env, "Failed to attach kprobe", -errno);
  }

  return create_link_from_bpf_link(env, link);
}

// BpfProgram.prototype.attachTracepoint(category: string, name: string): BpfLink
static napi_value napi_bpf_program_attach_tracepoint(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2];
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &js_this, NULL));

  if (argc < 2) {
    return throw_error(env, "Category and name arguments required");
  }

  bpf_program_wrap_t* wrap = napi_bpf_program_unwrap(env, js_this);
  if (wrap == NULL || wrap->prog == NULL) {
    return throw_error(env, "BpfProgram is invalid");
  }

  size_t cat_len;
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], NULL, 0, &cat_len));
  char* category = malloc(cat_len + 1);
  if (category == NULL) {
    return throw_error(env, "Failed to allocate memory");
  }
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], category, cat_len + 1, &cat_len));

  size_t name_len;
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[1], NULL, 0, &name_len));
  char* tp_name = malloc(name_len + 1);
  if (tp_name == NULL) {
    free(category);
    return throw_error(env, "Failed to allocate memory");
  }
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[1], tp_name, name_len + 1, &name_len));

  struct bpf_link* link = bpf_program__attach_tracepoint(wrap->prog, category, tp_name);
  free(category);
  free(tp_name);

  if (link == NULL) {
    return throw_libbpf_error(env, "Failed to attach tracepoint", -errno);
  }

  return create_link_from_bpf_link(env, link);
}

// BpfProgram.prototype.attachXdp(ifindex: number | string): BpfLink
static napi_value napi_bpf_program_attach_xdp(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &js_this, NULL));

  if (argc < 1) {
    return throw_error(env, "Interface argument required");
  }

  bpf_program_wrap_t* wrap = napi_bpf_program_unwrap(env, js_this);
  if (wrap == NULL || wrap->prog == NULL) {
    return throw_error(env, "BpfProgram is invalid");
  }

  int ifindex;
  napi_valuetype type;
  NAPI_CALL(env, napi_typeof(env, argv[0], &type));

  if (type == napi_number) {
    NAPI_CALL(env, napi_get_value_int32(env, argv[0], &ifindex));
  } else if (type == napi_string) {
    size_t name_len;
    NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], NULL, 0, &name_len));
    char* ifname = malloc(name_len + 1);
    if (ifname == NULL) {
      return throw_error(env, "Failed to allocate memory");
    }
    NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], ifname, name_len + 1, &name_len));

    ifindex = (int)if_nametoindex(ifname);
    free(ifname);

    if (ifindex == 0) {
      return throw_error(env, "Invalid interface name");
    }
  } else {
    return throw_error(env, "Interface must be a number or string");
  }

  struct bpf_link* link = bpf_program__attach_xdp(wrap->prog, ifindex);
  if (link == NULL) {
    return throw_libbpf_error(env, "Failed to attach XDP program", -errno);
  }

  return create_link_from_bpf_link(env, link);
}

// BpfProgram.prototype.attachRawTracepoint(name: string): BpfLink
static napi_value napi_bpf_program_attach_raw_tracepoint(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &js_this, NULL));

  if (argc < 1) {
    return throw_error(env, "Tracepoint name required");
  }

  bpf_program_wrap_t* wrap = napi_bpf_program_unwrap(env, js_this);
  if (wrap == NULL || wrap->prog == NULL) {
    return throw_error(env, "BpfProgram is invalid");
  }

  size_t name_len;
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], NULL, 0, &name_len));
  char* tp_name = malloc(name_len + 1);
  if (tp_name == NULL) {
    return throw_error(env, "Failed to allocate memory");
  }
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], tp_name, name_len + 1, &name_len));

  struct bpf_link* link = bpf_program__attach_raw_tracepoint(wrap->prog, tp_name);
  free(tp_name);

  if (link == NULL) {
    return throw_libbpf_error(env, "Failed to attach raw tracepoint", -errno);
  }

  return create_link_from_bpf_link(env, link);
}

// BpfProgram.prototype.pin(path: string): void
static napi_value napi_bpf_program_pin(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &js_this, NULL));

  if (argc < 1) {
    return throw_error(env, "Path argument required");
  }

  bpf_program_wrap_t* wrap = napi_bpf_program_unwrap(env, js_this);
  if (wrap == NULL || wrap->prog == NULL) {
    return throw_error(env, "BpfProgram is invalid");
  }

  size_t path_len;
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], NULL, 0, &path_len));
  char* path = malloc(path_len + 1);
  if (path == NULL) {
    return throw_error(env, "Failed to allocate memory");
  }
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], path, path_len + 1, &path_len));

  int ret = bpf_program__pin(wrap->prog, path);
  free(path);

  if (ret < 0) {
    return throw_libbpf_error(env, "Failed to pin program", ret);
  }

  napi_value undefined;
  NAPI_CALL(env, napi_get_undefined(env, &undefined));
  return undefined;
}

// BpfProgram.prototype.unpin(path: string): void
static napi_value napi_bpf_program_unpin(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &js_this, NULL));

  if (argc < 1) {
    return throw_error(env, "Path argument required");
  }

  bpf_program_wrap_t* wrap = napi_bpf_program_unwrap(env, js_this);
  if (wrap == NULL || wrap->prog == NULL) {
    return throw_error(env, "BpfProgram is invalid");
  }

  size_t path_len;
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], NULL, 0, &path_len));
  char* path = malloc(path_len + 1);
  if (path == NULL) {
    return throw_error(env, "Failed to allocate memory");
  }
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], path, path_len + 1, &path_len));

  int ret = bpf_program__unpin(wrap->prog, path);
  free(path);

  if (ret < 0) {
    return throw_libbpf_error(env, "Failed to unpin program", ret);
  }

  napi_value undefined;
  NAPI_CALL(env, napi_get_undefined(env, &undefined));
  return undefined;
}

// Getters
static napi_value napi_bpf_program_get_fd(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_program_wrap_t* wrap = napi_bpf_program_unwrap(env, js_this);

  napi_value result;
  NAPI_CALL(env, napi_create_int32(env, wrap ? wrap->fd : -1, &result));
  return result;
}

static napi_value napi_bpf_program_get_name(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_program_wrap_t* wrap = napi_bpf_program_unwrap(env, js_this);
  if (wrap == NULL) {
    return throw_error(env, "BpfProgram is invalid");
  }

  napi_value result;
  NAPI_CALL(env, napi_create_string_utf8(env, wrap->name, NAPI_AUTO_LENGTH, &result));
  return result;
}

static napi_value napi_bpf_program_get_type(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_program_wrap_t* wrap = napi_bpf_program_unwrap(env, js_this);
  if (wrap == NULL || wrap->prog == NULL) {
    return throw_error(env, "BpfProgram is invalid");
  }

  enum bpf_prog_type prog_type = bpf_program__type(wrap->prog);

  napi_value result;
  NAPI_CALL(env, napi_create_uint32(env, (uint32_t)prog_type, &result));
  return result;
}

static napi_value napi_bpf_program_get_section_name(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_program_wrap_t* wrap = napi_bpf_program_unwrap(env, js_this);
  if (wrap == NULL || wrap->prog == NULL) {
    return throw_error(env, "BpfProgram is invalid");
  }

  const char* sec_name = bpf_program__section_name(wrap->prog);

  napi_value result;
  NAPI_CALL(env, napi_create_string_utf8(env, sec_name ? sec_name : "", NAPI_AUTO_LENGTH, &result));
  return result;
}

static napi_value napi_bpf_program_get_autoload(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_program_wrap_t* wrap = napi_bpf_program_unwrap(env, js_this);
  if (wrap == NULL || wrap->prog == NULL) {
    return throw_error(env, "BpfProgram is invalid");
  }

  bool autoload = bpf_program__autoload(wrap->prog);

  napi_value result;
  NAPI_CALL(env, napi_get_boolean(env, autoload, &result));
  return result;
}

// BpfProgram.prototype.setAutoload(value: boolean): void
static napi_value napi_bpf_program_set_autoload(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &js_this, NULL));

  if (argc < 1) {
    return throw_error(env, "Value argument required");
  }

  bpf_program_wrap_t* wrap = napi_bpf_program_unwrap(env, js_this);
  if (wrap == NULL || wrap->prog == NULL) {
    return throw_error(env, "BpfProgram is invalid");
  }

  bool autoload;
  NAPI_CALL(env, napi_get_value_bool(env, argv[0], &autoload));

  int ret = bpf_program__set_autoload(wrap->prog, autoload);
  if (ret < 0) {
    return throw_libbpf_error(env, "Failed to set autoload", ret);
  }

  napi_value undefined;
  NAPI_CALL(env, napi_get_undefined(env, &undefined));
  return undefined;
}

// Constructor
static napi_value napi_bpf_program_constructor(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));
  return js_this;
}

napi_value bpf_program_init(napi_env env, napi_value exports) {
  napi_property_descriptor instance_props[] = {
    { "attach", NULL, napi_bpf_program_attach, NULL, NULL, NULL, napi_default, NULL },
    { "attachKprobe", NULL, napi_bpf_program_attach_kprobe, NULL, NULL, NULL, napi_default, NULL },
    { "attachTracepoint", NULL, napi_bpf_program_attach_tracepoint, NULL, NULL, NULL, napi_default, NULL },
    { "attachXdp", NULL, napi_bpf_program_attach_xdp, NULL, NULL, NULL, napi_default, NULL },
    { "attachRawTracepoint", NULL, napi_bpf_program_attach_raw_tracepoint, NULL, NULL, NULL, napi_default, NULL },
    { "pin", NULL, napi_bpf_program_pin, NULL, NULL, NULL, napi_default, NULL },
    { "unpin", NULL, napi_bpf_program_unpin, NULL, NULL, NULL, napi_default, NULL },
    { "setAutoload", NULL, napi_bpf_program_set_autoload, NULL, NULL, NULL, napi_default, NULL },
    { "fd", NULL, NULL, napi_bpf_program_get_fd, NULL, NULL, napi_default, NULL },
    { "name", NULL, NULL, napi_bpf_program_get_name, NULL, NULL, napi_default, NULL },
    { "type", NULL, NULL, napi_bpf_program_get_type, NULL, NULL, napi_default, NULL },
    { "sectionName", NULL, NULL, napi_bpf_program_get_section_name, NULL, NULL, napi_default, NULL },
    { "autoload", NULL, NULL, napi_bpf_program_get_autoload, NULL, NULL, napi_default, NULL },
  };

  napi_value constructor;
  NAPI_CALL(env, napi_define_class(
    env,
    "BpfProgram",
    NAPI_AUTO_LENGTH,
    napi_bpf_program_constructor,
    NULL,
    sizeof(instance_props) / sizeof(instance_props[0]),
    instance_props,
    &constructor
  ));

  NAPI_CALL(env, napi_create_reference(env, constructor, 1, &bpf_program_constructor_ref));
  NAPI_CALL(env, napi_set_named_property(env, exports, "BpfProgram", constructor));

  return exports;
}
