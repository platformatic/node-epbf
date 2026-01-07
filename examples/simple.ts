/**
 * Simple example - Check libbpf capabilities
 *
 * This example demonstrates basic node-ebpf functionality without
 * requiring a compiled BPF program or root privileges.
 *
 * Run with:
 *   node examples/simple.ts
 */

import {
  getLibbpfVersion,
  probeProgType,
  probeMapType,
  ProgType,
  MapType,
  setLogCallback,
} from "../dist/index.js";

// Enable logging
setLogCallback((level, message) => {
  const levels = ["WARN", "INFO", "DEBUG"];
  console.log(`[${levels[level]}] ${message}`);
});

console.log("node-ebpf Simple Example\n");
console.log(`libbpf version: ${getLibbpfVersion()}\n`);

// Check supported program types
console.log("Supported BPF Program Types:");
const progTypes = [
  { name: "KPROBE", type: ProgType.KPROBE },
  { name: "TRACEPOINT", type: ProgType.TRACEPOINT },
  { name: "XDP", type: ProgType.XDP },
  { name: "PERF_EVENT", type: ProgType.PERF_EVENT },
  { name: "CGROUP_SKB", type: ProgType.CGROUP_SKB },
  { name: "SOCKET_FILTER", type: ProgType.SOCKET_FILTER },
  { name: "SCHED_CLS", type: ProgType.SCHED_CLS },
  { name: "RAW_TRACEPOINT", type: ProgType.RAW_TRACEPOINT },
  { name: "TRACING", type: ProgType.TRACING },
  { name: "LSM", type: ProgType.LSM },
];

for (const { name, type } of progTypes) {
  const supported = probeProgType(type);
  console.log(`  ${name.padEnd(20)} ${supported ? "✓" : "✗"}`);
}

console.log("\nSupported BPF Map Types:");
const mapTypes = [
  { name: "HASH", type: MapType.HASH },
  { name: "ARRAY", type: MapType.ARRAY },
  { name: "PERF_EVENT_ARRAY", type: MapType.PERF_EVENT_ARRAY },
  { name: "RINGBUF", type: MapType.RINGBUF },
  { name: "LRU_HASH", type: MapType.LRU_HASH },
  { name: "PERCPU_HASH", type: MapType.PERCPU_HASH },
  { name: "PERCPU_ARRAY", type: MapType.PERCPU_ARRAY },
  { name: "STACK_TRACE", type: MapType.STACK_TRACE },
  { name: "LPM_TRIE", type: MapType.LPM_TRIE },
  { name: "BLOOM_FILTER", type: MapType.BLOOM_FILTER },
];

for (const { name, type } of mapTypes) {
  const supported = probeMapType(type);
  console.log(`  ${name.padEnd(20)} ${supported ? "✓" : "✗"}`);
}

console.log("\nDone!");
