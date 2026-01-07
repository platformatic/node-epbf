{
  "targets": [
    {
      "target_name": "node_ebpf",
      "sources": [
        "src/native/addon.c",
        "src/native/bpf_object.c",
        "src/native/bpf_map.c",
        "src/native/bpf_link.c",
        "src/native/bpf_program.c",
        "src/native/bpf_ringbuf.c",
        "src/native/utils.c"
      ],
      "include_dirs": [
        "include",
        "/usr/include",
        "/usr/local/include"
      ],
      "libraries": [
        "-lbpf",
        "-lelf",
        "-lz"
      ],
      "cflags": [
        "-Wall",
        "-Wextra",
        "-std=c11"
      ],
      "cflags!": [
        "-fno-exceptions"
      ],
      "defines": [
        "NAPI_VERSION=9"
      ],
      "conditions": [
        ["OS=='linux'", {
          "cflags": [
            "-D_GNU_SOURCE"
          ]
        }]
      ]
    }
  ]
}
