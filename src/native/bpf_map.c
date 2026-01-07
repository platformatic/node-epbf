#include "node_bpf.h"
#include <string.h>
#include <stdlib.h>

// Constructor reference for BpfMap class
static napi_ref bpf_map_constructor_ref = NULL;

// Weak reference callback for BpfMap instance tracking
static void napi_bpf_map_release(napi_env env, void* finalize_data, void* finalize_hint) {
  (void)env;
  (void)finalize_hint;

  bpf_map_wrap_t* wrap = (bpf_map_wrap_t*)finalize_data;
  if (wrap != NULL) {
    // Note: We don't close the map FD here because it's managed by the BpfObject
    free(wrap);
  }
}

// Get wrapped BpfMap from JS this
static bpf_map_wrap_t* napi_bpf_map_unwrap(napi_env env, napi_value js_this) {
  void* data;
  napi_status status = napi_unwrap(env, js_this, &data);
  if (status != napi_ok) {
    return NULL;
  }
  return (bpf_map_wrap_t*)data;
}

// Create a JS BpfMap from a native bpf_map pointer
napi_value create_map_from_bpf_map(napi_env env, struct bpf_map* map) {
  if (map == NULL) {
    napi_value null_val;
    napi_get_null(env, &null_val);
    return null_val;
  }

  // Create wrapper struct
  bpf_map_wrap_t* wrap = malloc(sizeof(bpf_map_wrap_t));
  if (wrap == NULL) {
    throw_error(env, "Failed to allocate map wrapper");
    return NULL;
  }

  wrap->map = map;
  wrap->fd = bpf_map__fd(map);
  wrap->key_size = bpf_map__key_size(map);
  wrap->value_size = bpf_map__value_size(map);
  wrap->max_entries = bpf_map__max_entries(map);
  wrap->type = bpf_map__type(map);

  // Get constructor and create new instance
  napi_value constructor;
  NAPI_CALL(env, napi_get_reference_value(env, bpf_map_constructor_ref, &constructor));

  napi_value instance;
  NAPI_CALL(env, napi_new_instance(env, constructor, 0, NULL, &instance));

  // Wrap native object
  NAPI_CALL(env, napi_wrap(env, instance, wrap, napi_bpf_map_release, NULL, NULL));

  return instance;
}

// BpfMap.prototype.lookup(key: Buffer): Buffer | null
static napi_value napi_bpf_map_lookup(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &js_this, NULL));

  if (argc < 1) {
    return throw_error(env, "Key argument required");
  }

  bpf_map_wrap_t* wrap = napi_bpf_map_unwrap(env, js_this);
  if (wrap == NULL || wrap->fd < 0) {
    return throw_error(env, "BpfMap is invalid");
  }

  // Check if it's a buffer
  bool is_buffer;
  NAPI_CALL(env, napi_is_buffer(env, argv[0], &is_buffer));
  if (!is_buffer) {
    return throw_error(env, "Key must be a Buffer");
  }

  // Get key data
  void* key;
  size_t key_len;
  NAPI_CALL(env, napi_get_buffer_info(env, argv[0], &key, &key_len));

  if (key_len != wrap->key_size) {
    return throw_error(env, "Key size mismatch");
  }

  // Allocate value buffer
  void* value = malloc(wrap->value_size);
  if (value == NULL) {
    return throw_error(env, "Failed to allocate value buffer");
  }

  // Perform lookup
  int ret = bpf_map_lookup_elem(wrap->fd, key, value);
  if (ret < 0) {
    free(value);
    if (errno == ENOENT) {
      napi_value null_val;
      NAPI_CALL(env, napi_get_null(env, &null_val));
      return null_val;
    }
    return throw_libbpf_error(env, "Failed to lookup map element", -errno);
  }

  // Create result buffer
  napi_value result;
  void* result_data;
  NAPI_CALL(env, napi_create_buffer_copy(env, wrap->value_size, value, &result_data, &result));
  free(value);

  return result;
}

// BpfMap.prototype.update(key: Buffer, value: Buffer, flags?: number): void
static napi_value napi_bpf_map_update(napi_env env, napi_callback_info info) {
  size_t argc = 3;
  napi_value argv[3];
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &js_this, NULL));

  if (argc < 2) {
    return throw_error(env, "Key and value arguments required");
  }

  bpf_map_wrap_t* wrap = napi_bpf_map_unwrap(env, js_this);
  if (wrap == NULL || wrap->fd < 0) {
    return throw_error(env, "BpfMap is invalid");
  }

  // Check buffers
  bool is_buffer;
  NAPI_CALL(env, napi_is_buffer(env, argv[0], &is_buffer));
  if (!is_buffer) {
    return throw_error(env, "Key must be a Buffer");
  }
  NAPI_CALL(env, napi_is_buffer(env, argv[1], &is_buffer));
  if (!is_buffer) {
    return throw_error(env, "Value must be a Buffer");
  }

  // Get key data
  void* key;
  size_t key_len;
  NAPI_CALL(env, napi_get_buffer_info(env, argv[0], &key, &key_len));

  if (key_len != wrap->key_size) {
    return throw_error(env, "Key size mismatch");
  }

  // Get value data
  void* value;
  size_t value_len;
  NAPI_CALL(env, napi_get_buffer_info(env, argv[1], &value, &value_len));

  if (value_len != wrap->value_size) {
    return throw_error(env, "Value size mismatch");
  }

  // Get flags (optional)
  __u64 flags = BPF_ANY;
  if (argc >= 3) {
    napi_valuetype type;
    NAPI_CALL(env, napi_typeof(env, argv[2], &type));
    if (type == napi_number) {
      uint32_t flags_val;
      NAPI_CALL(env, napi_get_value_uint32(env, argv[2], &flags_val));
      flags = flags_val;
    }
  }

  // Perform update
  int ret = bpf_map_update_elem(wrap->fd, key, value, flags);
  if (ret < 0) {
    return throw_libbpf_error(env, "Failed to update map element", -errno);
  }

  napi_value undefined;
  NAPI_CALL(env, napi_get_undefined(env, &undefined));
  return undefined;
}

// BpfMap.prototype.delete(key: Buffer): boolean
static napi_value napi_bpf_map_delete(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &js_this, NULL));

  if (argc < 1) {
    return throw_error(env, "Key argument required");
  }

  bpf_map_wrap_t* wrap = napi_bpf_map_unwrap(env, js_this);
  if (wrap == NULL || wrap->fd < 0) {
    return throw_error(env, "BpfMap is invalid");
  }

  // Check if it's a buffer
  bool is_buffer;
  NAPI_CALL(env, napi_is_buffer(env, argv[0], &is_buffer));
  if (!is_buffer) {
    return throw_error(env, "Key must be a Buffer");
  }

  // Get key data
  void* key;
  size_t key_len;
  NAPI_CALL(env, napi_get_buffer_info(env, argv[0], &key, &key_len));

  if (key_len != wrap->key_size) {
    return throw_error(env, "Key size mismatch");
  }

  // Perform delete
  int ret = bpf_map_delete_elem(wrap->fd, key);

  napi_value result;
  if (ret < 0) {
    if (errno == ENOENT) {
      NAPI_CALL(env, napi_get_boolean(env, false, &result));
      return result;
    }
    return throw_libbpf_error(env, "Failed to delete map element", -errno);
  }

  NAPI_CALL(env, napi_get_boolean(env, true, &result));
  return result;
}

// BpfMap.prototype.getNextKey(key?: Buffer): Buffer | null
static napi_value napi_bpf_map_get_next_key(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &js_this, NULL));

  bpf_map_wrap_t* wrap = napi_bpf_map_unwrap(env, js_this);
  if (wrap == NULL || wrap->fd < 0) {
    return throw_error(env, "BpfMap is invalid");
  }

  void* key = NULL;

  if (argc >= 1) {
    napi_valuetype type;
    NAPI_CALL(env, napi_typeof(env, argv[0], &type));

    if (type != napi_null && type != napi_undefined) {
      bool is_buffer;
      NAPI_CALL(env, napi_is_buffer(env, argv[0], &is_buffer));
      if (!is_buffer) {
        return throw_error(env, "Key must be a Buffer, null, or undefined");
      }

      size_t key_len;
      NAPI_CALL(env, napi_get_buffer_info(env, argv[0], &key, &key_len));

      if (key_len != wrap->key_size) {
        return throw_error(env, "Key size mismatch");
      }
    }
  }

  // Allocate next key buffer
  void* next_key = malloc(wrap->key_size);
  if (next_key == NULL) {
    return throw_error(env, "Failed to allocate key buffer");
  }

  // Get next key
  int ret = bpf_map_get_next_key(wrap->fd, key, next_key);
  if (ret < 0) {
    free(next_key);
    if (errno == ENOENT) {
      napi_value null_val;
      NAPI_CALL(env, napi_get_null(env, &null_val));
      return null_val;
    }
    return throw_libbpf_error(env, "Failed to get next key", -errno);
  }

  // Create result buffer
  napi_value result;
  void* result_data;
  NAPI_CALL(env, napi_create_buffer_copy(env, wrap->key_size, next_key, &result_data, &result));
  free(next_key);

  return result;
}

// Getters
static napi_value napi_bpf_map_get_fd(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_map_wrap_t* wrap = napi_bpf_map_unwrap(env, js_this);

  napi_value result;
  NAPI_CALL(env, napi_create_int32(env, wrap ? wrap->fd : -1, &result));
  return result;
}

static napi_value napi_bpf_map_get_name(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_map_wrap_t* wrap = napi_bpf_map_unwrap(env, js_this);
  if (wrap == NULL || wrap->map == NULL) {
    return throw_error(env, "BpfMap is invalid");
  }

  const char* name = bpf_map__name(wrap->map);

  napi_value result;
  NAPI_CALL(env, napi_create_string_utf8(env, name ? name : "", NAPI_AUTO_LENGTH, &result));
  return result;
}

static napi_value napi_bpf_map_get_type(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_map_wrap_t* wrap = napi_bpf_map_unwrap(env, js_this);

  napi_value result;
  NAPI_CALL(env, napi_create_uint32(env, wrap ? (uint32_t)wrap->type : 0, &result));
  return result;
}

static napi_value napi_bpf_map_get_key_size(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_map_wrap_t* wrap = napi_bpf_map_unwrap(env, js_this);

  napi_value result;
  NAPI_CALL(env, napi_create_uint32(env, wrap ? wrap->key_size : 0, &result));
  return result;
}

static napi_value napi_bpf_map_get_value_size(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_map_wrap_t* wrap = napi_bpf_map_unwrap(env, js_this);

  napi_value result;
  NAPI_CALL(env, napi_create_uint32(env, wrap ? wrap->value_size : 0, &result));
  return result;
}

static napi_value napi_bpf_map_get_max_entries(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_map_wrap_t* wrap = napi_bpf_map_unwrap(env, js_this);

  napi_value result;
  NAPI_CALL(env, napi_create_uint32(env, wrap ? wrap->max_entries : 0, &result));
  return result;
}

// Constructor
static napi_value napi_bpf_map_constructor(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));
  return js_this;
}

napi_value bpf_map_init(napi_env env, napi_value exports) {
  napi_property_descriptor instance_props[] = {
    { "lookup", NULL, napi_bpf_map_lookup, NULL, NULL, NULL, napi_default, NULL },
    { "update", NULL, napi_bpf_map_update, NULL, NULL, NULL, napi_default, NULL },
    { "delete", NULL, napi_bpf_map_delete, NULL, NULL, NULL, napi_default, NULL },
    { "getNextKey", NULL, napi_bpf_map_get_next_key, NULL, NULL, NULL, napi_default, NULL },
    { "fd", NULL, NULL, napi_bpf_map_get_fd, NULL, NULL, napi_default, NULL },
    { "name", NULL, NULL, napi_bpf_map_get_name, NULL, NULL, napi_default, NULL },
    { "type", NULL, NULL, napi_bpf_map_get_type, NULL, NULL, napi_default, NULL },
    { "keySize", NULL, NULL, napi_bpf_map_get_key_size, NULL, NULL, napi_default, NULL },
    { "valueSize", NULL, NULL, napi_bpf_map_get_value_size, NULL, NULL, napi_default, NULL },
    { "maxEntries", NULL, NULL, napi_bpf_map_get_max_entries, NULL, NULL, napi_default, NULL },
  };

  napi_value constructor;
  NAPI_CALL(env, napi_define_class(
    env,
    "BpfMap",
    NAPI_AUTO_LENGTH,
    napi_bpf_map_constructor,
    NULL,
    sizeof(instance_props) / sizeof(instance_props[0]),
    instance_props,
    &constructor
  ));

  // Store constructor reference for creating instances
  NAPI_CALL(env, napi_create_reference(env, constructor, 1, &bpf_map_constructor_ref));

  NAPI_CALL(env, napi_set_named_property(env, exports, "BpfMap", constructor));

  return exports;
}
