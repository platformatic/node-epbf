/**
 * kprobe example - Attach to a kernel function
 *
 * This example demonstrates:
 * - Loading a kprobe BPF program
 * - Attaching to a kernel function
 * - Reading from a BPF hash map
 *
 * Prerequisites:
 *   1. Compile a BPF program with a kprobe section
 *   2. Run with root: sudo node examples/kprobe.ts ./program.bpf.o
 */

import { BpfObject, setLogCallback, getLibbpfVersion } from "../dist/index.js";

// Enable libbpf logging
setLogCallback((level, message) => {
  const levels = ["WARN", "INFO", "DEBUG"];
  console.log(`[libbpf:${levels[level]}] ${message}`);
});

console.log(`node-ebpf kprobe example`);
console.log(`libbpf version: ${getLibbpfVersion()}\n`);

const bpfObjectPath = process.argv[2];

if (!bpfObjectPath) {
  console.error("Usage: node kprobe.ts <path-to-bpf-object.o>");
  console.error("\nExample BPF program (kprobe_example.bpf.c):");
  console.error(`
// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u64);
} call_count SEC(".maps");

SEC("kprobe/do_sys_open")
int trace_open(void *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __u64 *count, init_val = 1;

    count = bpf_map_lookup_elem(&call_count, &pid);
    if (count) {
        __sync_fetch_and_add(count, 1);
    } else {
        bpf_map_update_elem(&call_count, &pid, &init_val, BPF_ANY);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
`);
  process.exit(1);
}

let obj: ReturnType<typeof BpfObject.open> | null = null;
let link: ReturnType<ReturnType<typeof BpfObject.open>["program"]> extends infer P
  ? P extends { attachKprobe: (...args: unknown[]) => infer L }
    ? L
    : never
  : never;

try {
  // Open the BPF object
  console.log(`Opening BPF object: ${bpfObjectPath}`);
  obj = BpfObject.open(bpfObjectPath);

  console.log(`Object name: ${obj.name}`);

  // List programs
  console.log("\nPrograms:");
  for (const prog of obj.programs()) {
    console.log(`  - ${prog.name} (section: ${prog.sectionName}, type: ${prog.type})`);
  }

  // List maps
  console.log("\nMaps:");
  for (const map of obj.maps()) {
    console.log(
      `  - ${map.name}: type=${map.type}, key_size=${map.keySize}, value_size=${map.valueSize}, max_entries=${map.maxEntries}`
    );
  }

  // Load programs into kernel
  console.log("\nLoading BPF programs...");
  obj.load();
  console.log("Loaded successfully!");

  // Find the kprobe program (first one found)
  const programs = obj.programs();
  const kprobeProg = programs[0];

  if (!kprobeProg) {
    throw new Error("No programs found in BPF object");
  }

  // Attach the kprobe
  // You may need to adjust the function name based on kernel version
  const targetFunc = process.argv[3] || "do_sys_openat2";
  console.log(`\nAttaching kprobe to ${targetFunc}...`);

  try {
    link = kprobeProg.attachKprobe(targetFunc) as typeof link;
  } catch {
    // Try alternative function names
    console.log(`Failed, trying __x64_sys_openat...`);
    link = kprobeProg.attachKprobe("__x64_sys_openat") as typeof link;
  }

  console.log(`Attached! Link fd: ${(link as { fd: number }).fd}`);

  // Get the map (assume first map is the one we want)
  const maps = obj.maps();
  const dataMap = maps[0];

  if (!dataMap) {
    console.log("\nNo maps found, just running attached program...");
  } else {
    console.log(`\nMonitoring map '${dataMap.name}' (Ctrl+C to exit)...\n`);
  }

  // Poll the map periodically
  const readMap = () => {
    if (!dataMap) return;

    let entries = 0;
    for (const [keyBuf, valueBuf] of dataMap.entries()) {
      entries++;
      if (entries <= 10) {
        // Show first 10 entries
        const key = keyBuf.readUInt32LE(0);
        const value =
          dataMap.valueSize === 8
            ? valueBuf.readBigUInt64LE(0)
            : valueBuf.readUInt32LE(0);
        console.log(`  Key: ${key}, Value: ${value}`);
      }
    }
    if (entries > 10) {
      console.log(`  ... and ${entries - 10} more entries`);
    }
    if (entries > 0) {
      console.log("---");
    }
  };

  const interval = setInterval(readMap, 2000);

  // Handle cleanup
  const cleanup = () => {
    console.log("\nCleaning up...");
    clearInterval(interval);
    if (link && "destroy" in link) {
      (link as { destroy: () => void }).destroy();
    }
    if (obj) {
      obj.close();
    }
    console.log("Done!");
    process.exit(0);
  };

  process.on("SIGINT", cleanup);
  process.on("SIGTERM", cleanup);
} catch (error) {
  console.error("\nError:", error);
  if (obj) {
    obj.close();
  }
  process.exit(1);
}
