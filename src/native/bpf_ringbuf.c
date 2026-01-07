#include "node_bpf.h"
#include <uv.h>
#include <stdlib.h>
#include <string.h>

// Ring buffer wrapper structure
typedef struct {
  struct ring_buffer* rb;
  napi_env env;
  napi_threadsafe_function tsfn;
  napi_ref callback_ref;
  uv_poll_t* poll_handle;
  bool watching;
  bool closed;
} ring_buffer_wrap_t;

// Data passed to the callback
typedef struct {
  void* data;
  size_t size;
} ring_data_t;

// Ring buffer callback - called from libbpf
static int ring_buffer_sample_cb(void* ctx, void* data, size_t size) {
  ring_buffer_wrap_t* wrap = (ring_buffer_wrap_t*)ctx;

  if (wrap->closed || wrap->tsfn == NULL) {
    return 0;
  }

  // Copy the data since it may be invalidated after callback returns
  ring_data_t* ring_data = malloc(sizeof(ring_data_t));
  if (!ring_data) {
    return -ENOMEM;
  }

  ring_data->data = malloc(size);
  if (!ring_data->data) {
    free(ring_data);
    return -ENOMEM;
  }

  memcpy(ring_data->data, data, size);
  ring_data->size = size;

  // Queue the data to be processed on the main thread
  napi_status status = napi_call_threadsafe_function(wrap->tsfn, ring_data, napi_tsfn_nonblocking);
  if (status != napi_ok) {
    free(ring_data->data);
    free(ring_data);
    return -EAGAIN;
  }

  return 0;
}

// Called on main thread to invoke JS callback
static void ring_buffer_call_js(napi_env env, napi_value js_callback, void* context, void* data) {
  (void)context;

  if (env == NULL || data == NULL) {
    if (data) {
      ring_data_t* ring_data = (ring_data_t*)data;
      free(ring_data->data);
      free(ring_data);
    }
    return;
  }

  ring_data_t* ring_data = (ring_data_t*)data;

  napi_value global;
  napi_status status = napi_get_global(env, &global);
  if (status != napi_ok) {
    goto cleanup;
  }

  // Create buffer from the data
  napi_value buffer;
  void* buffer_data;
  status = napi_create_buffer_copy(env, ring_data->size, ring_data->data, &buffer_data, &buffer);
  if (status != napi_ok) {
    goto cleanup;
  }

  napi_value argv[1] = { buffer };
  napi_value result;
  status = napi_call_function(env, global, js_callback, 1, argv, &result);
  if (status != napi_ok) {
    // Check for pending exception
    bool is_pending;
    napi_is_exception_pending(env, &is_pending);
    // We can't do much here, just log or ignore
  }

cleanup:
  free(ring_data->data);
  free(ring_data);
}

// Destructor for ring buffer wrap
static void napi_bpf_ringbuf_destructor(napi_env env, void* data, void* hint) {
  (void)hint;
  ring_buffer_wrap_t* wrap = (ring_buffer_wrap_t*)data;

  if (wrap) {
    wrap->closed = true;

    if (wrap->tsfn) {
      napi_release_threadsafe_function(wrap->tsfn, napi_tsfn_abort);
      wrap->tsfn = NULL;
    }

    if (wrap->callback_ref) {
      napi_delete_reference(env, wrap->callback_ref);
      wrap->callback_ref = NULL;
    }

    if (wrap->rb) {
      ring_buffer__free(wrap->rb);
      wrap->rb = NULL;
    }

    free(wrap);
  }
}

// RingBuffer.create(mapFd, callback)
static napi_value napi_bpf_ringbuf_create(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2];
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL));

  if (argc < 2) {
    napi_throw_type_error(env, NULL, "Expected 2 arguments: mapFd, callback");
    return NULL;
  }

  // Get map fd
  int32_t map_fd;
  NAPI_CALL(env, napi_get_value_int32(env, argv[0], &map_fd));

  // Verify callback is a function
  napi_valuetype callback_type;
  NAPI_CALL(env, napi_typeof(env, argv[1], &callback_type));
  if (callback_type != napi_function) {
    napi_throw_type_error(env, NULL, "Second argument must be a callback function");
    return NULL;
  }

  // Create wrapper
  ring_buffer_wrap_t* wrap = calloc(1, sizeof(ring_buffer_wrap_t));
  if (!wrap) {
    return throw_error(env, "Failed to allocate ring buffer wrapper");
  }

  wrap->env = env;
  wrap->closed = false;

  // Create reference to callback
  NAPI_CALL(env, napi_create_reference(env, argv[1], 1, &wrap->callback_ref));

  // Create threadsafe function
  napi_value resource_name;
  NAPI_CALL(env, napi_create_string_utf8(env, "RingBufferCallback", NAPI_AUTO_LENGTH, &resource_name));

  napi_status status = napi_create_threadsafe_function(
    env,
    argv[1],           // JS callback
    NULL,              // async resource
    resource_name,     // resource name
    0,                 // max queue size (0 = unlimited)
    1,                 // initial thread count
    NULL,              // thread finalize data
    NULL,              // thread finalize callback
    NULL,              // context
    ring_buffer_call_js, // call JS callback
    &wrap->tsfn
  );

  if (status != napi_ok) {
    napi_delete_reference(env, wrap->callback_ref);
    free(wrap);
    return throw_error(env, "Failed to create threadsafe function");
  }

  // Create ring buffer
  wrap->rb = ring_buffer__new(map_fd, ring_buffer_sample_cb, wrap, NULL);
  if (!wrap->rb) {
    napi_release_threadsafe_function(wrap->tsfn, napi_tsfn_abort);
    napi_delete_reference(env, wrap->callback_ref);
    free(wrap);
    return throw_libbpf_error(env, "Failed to create ring buffer", errno);
  }

  // Create external with destructor
  napi_value external;
  NAPI_CALL(env, napi_create_external(env, wrap, napi_bpf_ringbuf_destructor, NULL, &external));

  return external;
}

// RingBuffer.poll(external, timeoutMs)
static napi_value napi_bpf_ringbuf_poll(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2];
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL));

  if (argc < 1) {
    napi_throw_type_error(env, NULL, "Expected at least 1 argument: ringbuf");
    return NULL;
  }

  ring_buffer_wrap_t* wrap;
  NAPI_CALL(env, napi_get_value_external(env, argv[0], (void**)&wrap));

  if (!wrap || !wrap->rb || wrap->closed) {
    return throw_error(env, "Ring buffer is closed");
  }

  int timeout_ms = 0;
  if (argc >= 2) {
    NAPI_CALL(env, napi_get_value_int32(env, argv[1], &timeout_ms));
  }

  int err = ring_buffer__poll(wrap->rb, timeout_ms);

  napi_value result;
  NAPI_CALL(env, napi_create_int32(env, err, &result));
  return result;
}

// RingBuffer.consume(external)
static napi_value napi_bpf_ringbuf_consume(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL));

  if (argc < 1) {
    napi_throw_type_error(env, NULL, "Expected 1 argument: ringbuf");
    return NULL;
  }

  ring_buffer_wrap_t* wrap;
  NAPI_CALL(env, napi_get_value_external(env, argv[0], (void**)&wrap));

  if (!wrap || !wrap->rb || wrap->closed) {
    return throw_error(env, "Ring buffer is closed");
  }

  int consumed = ring_buffer__consume(wrap->rb);

  napi_value result;
  NAPI_CALL(env, napi_create_int32(env, consumed, &result));
  return result;
}

// RingBuffer.epollFd(external)
static napi_value napi_bpf_ringbuf_epoll_fd(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL));

  if (argc < 1) {
    napi_throw_type_error(env, NULL, "Expected 1 argument: ringbuf");
    return NULL;
  }

  ring_buffer_wrap_t* wrap;
  NAPI_CALL(env, napi_get_value_external(env, argv[0], (void**)&wrap));

  if (!wrap || !wrap->rb || wrap->closed) {
    return throw_error(env, "Ring buffer is closed");
  }

  int fd = ring_buffer__epoll_fd(wrap->rb);

  napi_value result;
  NAPI_CALL(env, napi_create_int32(env, fd, &result));
  return result;
}

// libuv poll callback - called when epoll fd is readable
static void ringbuf_poll_cb(uv_poll_t* handle, int status, int events) {
  ring_buffer_wrap_t* wrap = (ring_buffer_wrap_t*)handle->data;

  if (status < 0 || wrap->closed || !wrap->rb) {
    return;
  }

  if (events & UV_READABLE) {
    // Consume all available data - this will trigger callbacks
    ring_buffer__consume(wrap->rb);
  }
}

// Callback when poll handle is closed
static void ringbuf_poll_close_cb(uv_handle_t* handle) {
  free(handle);
}

// RingBuffer.startPolling(external) - start watching for data
static napi_value napi_bpf_ringbuf_start(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL));

  if (argc < 1) {
    napi_throw_type_error(env, NULL, "Expected 1 argument: ringbuf");
    return NULL;
  }

  ring_buffer_wrap_t* wrap;
  NAPI_CALL(env, napi_get_value_external(env, argv[0], (void**)&wrap));

  if (!wrap || !wrap->rb || wrap->closed) {
    return throw_error(env, "Ring buffer is closed");
  }

  if (wrap->watching) {
    // Already watching
    napi_value undefined;
    napi_get_undefined(env, &undefined);
    return undefined;
  }

  // Get the event loop
  uv_loop_t* loop;
  NAPI_CALL(env, napi_get_uv_event_loop(env, &loop));

  // Get epoll fd
  int epoll_fd = ring_buffer__epoll_fd(wrap->rb);
  if (epoll_fd < 0) {
    return throw_error(env, "Failed to get epoll fd");
  }

  // Create poll handle
  wrap->poll_handle = malloc(sizeof(uv_poll_t));
  if (!wrap->poll_handle) {
    return throw_error(env, "Failed to allocate poll handle");
  }

  int ret = uv_poll_init(loop, wrap->poll_handle, epoll_fd);
  if (ret < 0) {
    free(wrap->poll_handle);
    wrap->poll_handle = NULL;
    return throw_error(env, "Failed to init poll handle");
  }

  wrap->poll_handle->data = wrap;

  ret = uv_poll_start(wrap->poll_handle, UV_READABLE, ringbuf_poll_cb);
  if (ret < 0) {
    uv_close((uv_handle_t*)wrap->poll_handle, ringbuf_poll_close_cb);
    wrap->poll_handle = NULL;
    return throw_error(env, "Failed to start polling");
  }

  wrap->watching = true;

  napi_value undefined;
  napi_get_undefined(env, &undefined);
  return undefined;
}

// RingBuffer.stopPolling(external) - stop watching for data
static napi_value napi_bpf_ringbuf_stop(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL));

  if (argc < 1) {
    napi_throw_type_error(env, NULL, "Expected 1 argument: ringbuf");
    return NULL;
  }

  ring_buffer_wrap_t* wrap;
  NAPI_CALL(env, napi_get_value_external(env, argv[0], (void**)&wrap));

  if (!wrap) {
    napi_value undefined;
    napi_get_undefined(env, &undefined);
    return undefined;
  }

  if (wrap->watching && wrap->poll_handle) {
    uv_poll_stop(wrap->poll_handle);
    uv_close((uv_handle_t*)wrap->poll_handle, ringbuf_poll_close_cb);
    wrap->poll_handle = NULL;
    wrap->watching = false;
  }

  napi_value undefined;
  napi_get_undefined(env, &undefined);
  return undefined;
}

// RingBuffer.close(external)
static napi_value napi_bpf_ringbuf_close(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  NAPI_CALL(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL));

  if (argc < 1) {
    napi_throw_type_error(env, NULL, "Expected 1 argument: ringbuf");
    return NULL;
  }

  ring_buffer_wrap_t* wrap;
  NAPI_CALL(env, napi_get_value_external(env, argv[0], (void**)&wrap));

  if (!wrap) {
    napi_value undefined;
    napi_get_undefined(env, &undefined);
    return undefined;
  }

  wrap->closed = true;

  // Stop polling if active
  if (wrap->watching && wrap->poll_handle) {
    uv_poll_stop(wrap->poll_handle);
    uv_close((uv_handle_t*)wrap->poll_handle, ringbuf_poll_close_cb);
    wrap->poll_handle = NULL;
    wrap->watching = false;
  }

  if (wrap->tsfn) {
    napi_release_threadsafe_function(wrap->tsfn, napi_tsfn_release);
    wrap->tsfn = NULL;
  }

  if (wrap->rb) {
    ring_buffer__free(wrap->rb);
    wrap->rb = NULL;
  }

  napi_value undefined;
  napi_get_undefined(env, &undefined);
  return undefined;
}

// Initialize ring buffer exports
napi_value ring_buffer_init(napi_env env, napi_value exports) {
  napi_property_descriptor ringbuf_props[] = {
    { "ringBufferCreate", NULL, napi_bpf_ringbuf_create, NULL, NULL, NULL, napi_default, NULL },
    { "ringBufferPoll", NULL, napi_bpf_ringbuf_poll, NULL, NULL, NULL, napi_default, NULL },
    { "ringBufferConsume", NULL, napi_bpf_ringbuf_consume, NULL, NULL, NULL, napi_default, NULL },
    { "ringBufferEpollFd", NULL, napi_bpf_ringbuf_epoll_fd, NULL, NULL, NULL, napi_default, NULL },
    { "ringBufferStart", NULL, napi_bpf_ringbuf_start, NULL, NULL, NULL, napi_default, NULL },
    { "ringBufferStop", NULL, napi_bpf_ringbuf_stop, NULL, NULL, NULL, napi_default, NULL },
    { "ringBufferClose", NULL, napi_bpf_ringbuf_close, NULL, NULL, NULL, napi_default, NULL },
  };

  NAPI_CALL(env, napi_define_properties(env, exports, sizeof(ringbuf_props) / sizeof(ringbuf_props[0]), ringbuf_props));

  return exports;
}
