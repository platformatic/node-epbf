#include "node_bpf.h"
#include <string.h>
#include <stdlib.h>

// Constructor reference for BpfObject class
static napi_ref bpf_object_constructor_ref = NULL;

// Release callback for BpfObject instance
static void napi_bpf_object_release(napi_env env, void* finalize_data, void* finalize_hint) {
  (void)env;
  (void)finalize_hint;

  bpf_object_wrap_t* wrap = (bpf_object_wrap_t*)finalize_data;
  if (wrap != NULL) {
    if (wrap->obj != NULL) {
      bpf_object__close(wrap->obj);
      wrap->obj = NULL;
    }
    free(wrap);
  }
}

// Get wrapped BpfObject from JS this
static bpf_object_wrap_t* napi_bpf_object_unwrap(napi_env env, napi_value js_this) {
  void* data;
  napi_status status = napi_unwrap(env, js_this, &data);
  if (status != napi_ok) {
    return NULL;
  }
  return (bpf_object_wrap_t*)data;
}

// BpfObject.open(path: string): BpfObject
static napi_value napi_bpf_object_open(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL));

  if (argc < 1) {
    return throw_error(env, "Path argument required");
  }

  // Get path string
  size_t path_len;
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], NULL, 0, &path_len));
  char* path = malloc(path_len + 1);
  if (path == NULL) {
    return throw_error(env, "Failed to allocate memory");
  }
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], path, path_len + 1, &path_len));

  // Open BPF object
  struct bpf_object* obj = bpf_object__open(path);
  free(path);

  if (obj == NULL) {
    return throw_libbpf_error(env, "Failed to open BPF object", -errno);
  }

  // Create wrapper struct
  bpf_object_wrap_t* wrap = malloc(sizeof(bpf_object_wrap_t));
  if (wrap == NULL) {
    bpf_object__close(obj);
    return throw_error(env, "Failed to allocate wrapper");
  }
  wrap->obj = obj;
  wrap->loaded = false;

  // Get constructor and create new instance
  napi_value constructor;
  NAPI_CALL(env, napi_get_reference_value(env, bpf_object_constructor_ref, &constructor));

  napi_value instance;
  NAPI_CALL(env, napi_new_instance(env, constructor, 0, NULL, &instance));

  // Wrap native object
  NAPI_CALL(env, napi_wrap(env, instance, wrap, napi_bpf_object_release, NULL, NULL));

  return instance;
}

// BpfObject.openBuffer(buffer: Buffer): BpfObject
static napi_value napi_bpf_object_open_buffer(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2];
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL));

  if (argc < 1) {
    return throw_error(env, "Buffer argument required");
  }

  // Check if it's a buffer
  bool is_buffer;
  NAPI_CALL(env, napi_is_buffer(env, argv[0], &is_buffer));
  if (!is_buffer) {
    return throw_error(env, "First argument must be a Buffer");
  }

  // Get buffer data
  void* data;
  size_t length;
  NAPI_CALL(env, napi_get_buffer_info(env, argv[0], &data, &length));

  // Get optional name
  const char* name = "buffer";
  char name_buf[256];
  if (argc >= 2) {
    napi_valuetype type;
    NAPI_CALL(env, napi_typeof(env, argv[1], &type));
    if (type == napi_string) {
      size_t name_len;
      NAPI_CALL(env, napi_get_value_string_utf8(env, argv[1], name_buf, sizeof(name_buf), &name_len));
      name = name_buf;
    }
  }

  // Open BPF object from memory
  struct bpf_object* obj = bpf_object__open_mem(data, length, NULL);
  if (obj == NULL) {
    return throw_libbpf_error(env, "Failed to open BPF object from buffer", -errno);
  }

  (void)name; // Name can be used with opts in future

  // Create wrapper struct
  bpf_object_wrap_t* wrap = malloc(sizeof(bpf_object_wrap_t));
  if (wrap == NULL) {
    bpf_object__close(obj);
    return throw_error(env, "Failed to allocate wrapper");
  }
  wrap->obj = obj;
  wrap->loaded = false;

  // Get constructor and create new instance
  napi_value constructor;
  NAPI_CALL(env, napi_get_reference_value(env, bpf_object_constructor_ref, &constructor));

  napi_value instance;
  NAPI_CALL(env, napi_new_instance(env, constructor, 0, NULL, &instance));

  // Wrap native object
  NAPI_CALL(env, napi_wrap(env, instance, wrap, napi_bpf_object_release, NULL, NULL));

  return instance;
}

// BpfObject.prototype.load(): void
static napi_value napi_bpf_object_load(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_object_wrap_t* wrap = napi_bpf_object_unwrap(env, js_this);
  if (wrap == NULL || wrap->obj == NULL) {
    return throw_error(env, "BpfObject is closed");
  }

  if (wrap->loaded) {
    return throw_error(env, "BpfObject is already loaded");
  }

  int ret = bpf_object__load(wrap->obj);
  if (ret < 0) {
    return throw_libbpf_error(env, "Failed to load BPF object", ret);
  }

  wrap->loaded = true;

  napi_value undefined;
  NAPI_CALL(env, napi_get_undefined(env, &undefined));
  return undefined;
}

// BpfObject.prototype.close(): void
static napi_value napi_bpf_object_close(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_object_wrap_t* wrap = napi_bpf_object_unwrap(env, js_this);
  if (wrap != NULL && wrap->obj != NULL) {
    bpf_object__close(wrap->obj);
    wrap->obj = NULL;
    wrap->loaded = false;
  }

  napi_value undefined;
  NAPI_CALL(env, napi_get_undefined(env, &undefined));
  return undefined;
}

// BpfObject.prototype.name getter
static napi_value napi_bpf_object_get_name(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_object_wrap_t* wrap = napi_bpf_object_unwrap(env, js_this);
  if (wrap == NULL || wrap->obj == NULL) {
    return throw_error(env, "BpfObject is closed");
  }

  const char* name = bpf_object__name(wrap->obj);

  napi_value result;
  NAPI_CALL(env, napi_create_string_utf8(env, name ? name : "", NAPI_AUTO_LENGTH, &result));
  return result;
}

// BpfObject.prototype.isLoaded getter
static napi_value napi_bpf_object_get_loaded(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_object_wrap_t* wrap = napi_bpf_object_unwrap(env, js_this);

  napi_value result;
  NAPI_CALL(env, napi_get_boolean(env, wrap != NULL && wrap->loaded, &result));
  return result;
}

// BpfObject.prototype.program(name: string): BpfProgram
static napi_value napi_bpf_object_get_program(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &js_this, NULL));

  if (argc < 1) {
    return throw_error(env, "Program name required");
  }

  bpf_object_wrap_t* wrap = napi_bpf_object_unwrap(env, js_this);
  if (wrap == NULL || wrap->obj == NULL) {
    return throw_error(env, "BpfObject is closed");
  }

  // Get program name
  size_t name_len;
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], NULL, 0, &name_len));
  char* name = malloc(name_len + 1);
  if (name == NULL) {
    return throw_error(env, "Failed to allocate memory");
  }
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], name, name_len + 1, &name_len));

  struct bpf_program* prog = bpf_object__find_program_by_name(wrap->obj, name);
  free(name);

  if (prog == NULL) {
    napi_value null_val;
    NAPI_CALL(env, napi_get_null(env, &null_val));
    return null_val;
  }

  return create_program_from_bpf_program(env, prog);
}

// BpfObject.prototype.programs(): BpfProgram[]
static napi_value napi_bpf_object_get_programs(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_object_wrap_t* wrap = napi_bpf_object_unwrap(env, js_this);
  if (wrap == NULL || wrap->obj == NULL) {
    return throw_error(env, "BpfObject is closed");
  }

  napi_value array;
  NAPI_CALL(env, napi_create_array(env, &array));

  struct bpf_program* prog;
  uint32_t index = 0;
  bpf_object__for_each_program(prog, wrap->obj) {
    napi_value js_prog = create_program_from_bpf_program(env, prog);
    NAPI_CALL(env, napi_set_element(env, array, index++, js_prog));
  }

  return array;
}

// BpfObject.prototype.map(name: string): BpfMap
static napi_value napi_bpf_object_get_map(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &js_this, NULL));

  if (argc < 1) {
    return throw_error(env, "Map name required");
  }

  bpf_object_wrap_t* wrap = napi_bpf_object_unwrap(env, js_this);
  if (wrap == NULL || wrap->obj == NULL) {
    return throw_error(env, "BpfObject is closed");
  }

  // Get map name
  size_t name_len;
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], NULL, 0, &name_len));
  char* name = malloc(name_len + 1);
  if (name == NULL) {
    return throw_error(env, "Failed to allocate memory");
  }
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], name, name_len + 1, &name_len));

  struct bpf_map* map = bpf_object__find_map_by_name(wrap->obj, name);
  free(name);

  if (map == NULL) {
    napi_value null_val;
    NAPI_CALL(env, napi_get_null(env, &null_val));
    return null_val;
  }

  return create_map_from_bpf_map(env, map);
}

// BpfObject.prototype.maps(): BpfMap[]
static napi_value napi_bpf_object_get_maps(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_object_wrap_t* wrap = napi_bpf_object_unwrap(env, js_this);
  if (wrap == NULL || wrap->obj == NULL) {
    return throw_error(env, "BpfObject is closed");
  }

  napi_value array;
  NAPI_CALL(env, napi_create_array(env, &array));

  struct bpf_map* map;
  uint32_t index = 0;
  bpf_object__for_each_map(map, wrap->obj) {
    napi_value js_map = create_map_from_bpf_map(env, map);
    NAPI_CALL(env, napi_set_element(env, array, index++, js_map));
  }

  return array;
}

// Constructor (empty, we create instances via static methods)
static napi_value napi_bpf_object_constructor(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));
  return js_this;
}

napi_value bpf_object_init(napi_env env, napi_value exports) {
  napi_property_descriptor instance_props[] = {
    { "load", NULL, napi_bpf_object_load, NULL, NULL, NULL, napi_default, NULL },
    { "close", NULL, napi_bpf_object_close, NULL, NULL, NULL, napi_default, NULL },
    { "program", NULL, napi_bpf_object_get_program, NULL, NULL, NULL, napi_default, NULL },
    { "programs", NULL, napi_bpf_object_get_programs, NULL, NULL, NULL, napi_default, NULL },
    { "map", NULL, napi_bpf_object_get_map, NULL, NULL, NULL, napi_default, NULL },
    { "maps", NULL, napi_bpf_object_get_maps, NULL, NULL, NULL, napi_default, NULL },
    { "name", NULL, NULL, napi_bpf_object_get_name, NULL, NULL, napi_default, NULL },
    { "isLoaded", NULL, NULL, napi_bpf_object_get_loaded, NULL, NULL, napi_default, NULL },
  };

  napi_value constructor;
  NAPI_CALL(env, napi_define_class(
    env,
    "BpfObject",
    NAPI_AUTO_LENGTH,
    napi_bpf_object_constructor,
    NULL,
    sizeof(instance_props) / sizeof(instance_props[0]),
    instance_props,
    &constructor
  ));

  // Store constructor reference for creating instances
  NAPI_CALL(env, napi_create_reference(env, constructor, 1, &bpf_object_constructor_ref));

  // Add static methods
  napi_value open_fn;
  NAPI_CALL(env, napi_create_function(env, "open", NAPI_AUTO_LENGTH, napi_bpf_object_open, NULL, &open_fn));
  NAPI_CALL(env, napi_set_named_property(env, constructor, "open", open_fn));

  napi_value open_buffer_fn;
  NAPI_CALL(env, napi_create_function(env, "openBuffer", NAPI_AUTO_LENGTH, napi_bpf_object_open_buffer, NULL, &open_buffer_fn));
  NAPI_CALL(env, napi_set_named_property(env, constructor, "openBuffer", open_buffer_fn));

  NAPI_CALL(env, napi_set_named_property(env, exports, "BpfObject", constructor));

  return exports;
}
