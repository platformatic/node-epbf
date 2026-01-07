#include "node_bpf.h"
#include <string.h>
#include <stdlib.h>

// Constructor reference for BpfLink class
static napi_ref bpf_link_constructor_ref = NULL;

// Weak reference callback for BpfLink instance tracking
static void napi_bpf_link_release(napi_env env, void* finalize_data, void* finalize_hint) {
  (void)env;
  (void)finalize_hint;

  bpf_link_wrap_t* wrap = (bpf_link_wrap_t*)finalize_data;
  if (wrap != NULL) {
    if (wrap->link != NULL) {
      bpf_link__destroy(wrap->link);
      wrap->link = NULL;
    }
    free(wrap);
  }
}

// Get wrapped BpfLink from JS this
static bpf_link_wrap_t* napi_bpf_link_unwrap(napi_env env, napi_value js_this) {
  void* data;
  napi_status status = napi_unwrap(env, js_this, &data);
  if (status != napi_ok) {
    return NULL;
  }
  return (bpf_link_wrap_t*)data;
}

// Create a JS BpfLink from a native bpf_link pointer
napi_value create_link_from_bpf_link(napi_env env, struct bpf_link* link) {
  if (link == NULL) {
    napi_value null_val;
    napi_get_null(env, &null_val);
    return null_val;
  }

  // Create wrapper struct
  bpf_link_wrap_t* wrap = malloc(sizeof(bpf_link_wrap_t));
  if (wrap == NULL) {
    throw_error(env, "Failed to allocate link wrapper");
    return NULL;
  }

  wrap->link = link;
  wrap->fd = bpf_link__fd(link);

  // Get constructor and create new instance
  napi_value constructor;
  NAPI_CALL(env, napi_get_reference_value(env, bpf_link_constructor_ref, &constructor));

  napi_value instance;
  NAPI_CALL(env, napi_new_instance(env, constructor, 0, NULL, &instance));

  // Wrap native object
  NAPI_CALL(env, napi_wrap(env, instance, wrap, napi_bpf_link_release, NULL, NULL));

  return instance;
}

// BpfLink.prototype.destroy(): void
static napi_value napi_bpf_link_destroy(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_link_wrap_t* wrap = napi_bpf_link_unwrap(env, js_this);
  if (wrap != NULL && wrap->link != NULL) {
    bpf_link__destroy(wrap->link);
    wrap->link = NULL;
    wrap->fd = -1;
  }

  napi_value undefined;
  NAPI_CALL(env, napi_get_undefined(env, &undefined));
  return undefined;
}

// BpfLink.prototype.detach(): void
static napi_value napi_bpf_link_detach(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_link_wrap_t* wrap = napi_bpf_link_unwrap(env, js_this);
  if (wrap == NULL || wrap->link == NULL) {
    return throw_error(env, "BpfLink is invalid");
  }

  int ret = bpf_link__detach(wrap->link);
  if (ret < 0) {
    return throw_libbpf_error(env, "Failed to detach link", ret);
  }

  napi_value undefined;
  NAPI_CALL(env, napi_get_undefined(env, &undefined));
  return undefined;
}

// BpfLink.prototype.pin(path: string): void
static napi_value napi_bpf_link_pin(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, &js_this, NULL));

  if (argc < 1) {
    return throw_error(env, "Path argument required");
  }

  bpf_link_wrap_t* wrap = napi_bpf_link_unwrap(env, js_this);
  if (wrap == NULL || wrap->link == NULL) {
    return throw_error(env, "BpfLink is invalid");
  }

  // Get path string
  size_t path_len;
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], NULL, 0, &path_len));
  char* path = malloc(path_len + 1);
  if (path == NULL) {
    return throw_error(env, "Failed to allocate memory");
  }
  NAPI_CALL(env, napi_get_value_string_utf8(env, argv[0], path, path_len + 1, &path_len));

  int ret = bpf_link__pin(wrap->link, path);
  free(path);

  if (ret < 0) {
    return throw_libbpf_error(env, "Failed to pin link", ret);
  }

  napi_value undefined;
  NAPI_CALL(env, napi_get_undefined(env, &undefined));
  return undefined;
}

// BpfLink.prototype.unpin(): void
static napi_value napi_bpf_link_unpin(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_link_wrap_t* wrap = napi_bpf_link_unwrap(env, js_this);
  if (wrap == NULL || wrap->link == NULL) {
    return throw_error(env, "BpfLink is invalid");
  }

  int ret = bpf_link__unpin(wrap->link);
  if (ret < 0) {
    return throw_libbpf_error(env, "Failed to unpin link", ret);
  }

  napi_value undefined;
  NAPI_CALL(env, napi_get_undefined(env, &undefined));
  return undefined;
}

// Getters
static napi_value napi_bpf_link_get_fd(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_link_wrap_t* wrap = napi_bpf_link_unwrap(env, js_this);

  napi_value result;
  NAPI_CALL(env, napi_create_int32(env, wrap ? wrap->fd : -1, &result));
  return result;
}

static napi_value napi_bpf_link_get_is_valid(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));

  bpf_link_wrap_t* wrap = napi_bpf_link_unwrap(env, js_this);

  napi_value result;
  NAPI_CALL(env, napi_get_boolean(env, wrap != NULL && wrap->link != NULL, &result));
  return result;
}

// Constructor
static napi_value napi_bpf_link_constructor(napi_env env, napi_callback_info info) {
  napi_value js_this;
  NAPI_CALL(env, napi_get_cb_info(env, info, NULL, NULL, &js_this, NULL));
  return js_this;
}

napi_value bpf_link_init(napi_env env, napi_value exports) {
  napi_property_descriptor instance_props[] = {
    { "destroy", NULL, napi_bpf_link_destroy, NULL, NULL, NULL, napi_default, NULL },
    { "detach", NULL, napi_bpf_link_detach, NULL, NULL, NULL, napi_default, NULL },
    { "pin", NULL, napi_bpf_link_pin, NULL, NULL, NULL, napi_default, NULL },
    { "unpin", NULL, napi_bpf_link_unpin, NULL, NULL, NULL, napi_default, NULL },
    { "fd", NULL, NULL, napi_bpf_link_get_fd, NULL, NULL, napi_default, NULL },
    { "isValid", NULL, NULL, napi_bpf_link_get_is_valid, NULL, NULL, napi_default, NULL },
  };

  napi_value constructor;
  NAPI_CALL(env, napi_define_class(
    env,
    "BpfLink",
    NAPI_AUTO_LENGTH,
    napi_bpf_link_constructor,
    NULL,
    sizeof(instance_props) / sizeof(instance_props[0]),
    instance_props,
    &constructor
  ));

  // Store constructor reference for creating instances
  NAPI_CALL(env, napi_create_reference(env, constructor, 1, &bpf_link_constructor_ref));

  NAPI_CALL(env, napi_set_named_property(env, exports, "BpfLink", constructor));

  return exports;
}
