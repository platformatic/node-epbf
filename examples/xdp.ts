/**
 * XDP example - Attach an XDP program to a network interface
 *
 * This example demonstrates:
 * - Loading an XDP BPF program
 * - Attaching to a network interface
 * - Reading packet statistics from a BPF map
 *
 * Prerequisites:
 *   1. Compile the XDP BPF program:
 *      cd examples/bpf && make xdp_pass.bpf.o
 *   2. Run with root:
 *      sudo node examples/xdp.ts ./examples/bpf/xdp_pass.bpf.o eth0
 */

import { BpfObject, setLogCallback, getLibbpfVersion } from "../dist/index.js";

// Enable libbpf logging
setLogCallback((level, message) => {
  const levels = ["WARN", "INFO", "DEBUG"];
  if (level <= 1) {
    console.log(`[libbpf:${levels[level]}] ${message}`);
  }
});

console.log(`node-ebpf XDP example`);
console.log(`libbpf version: ${getLibbpfVersion()}\n`);

const bpfObjectPath = process.argv[2];
const ifaceName = process.argv[3];

if (!bpfObjectPath || !ifaceName) {
  console.error("Usage: node xdp.ts <path-to-bpf-object.o> <interface>");
  console.error("Example: node xdp.ts ./examples/bpf/xdp_pass.bpf.o eth0");
  console.error("\nTo compile the example BPF program:");
  console.error("  cd examples/bpf && make xdp_pass.bpf.o");
  process.exit(1);
}

const XDP_ACTIONS = ["XDP_ABORTED", "XDP_DROP", "XDP_PASS", "XDP_TX", "XDP_REDIRECT"];

let obj: ReturnType<typeof BpfObject.open> | null = null;
let link: ReturnType<ReturnType<typeof BpfObject.open>["program"]> extends infer P
  ? P extends { attachXdp: (...args: unknown[]) => infer L }
    ? L
    : never
  : never;

try {
  // Open and load the BPF object
  console.log(`Opening BPF object: ${bpfObjectPath}`);
  obj = BpfObject.open(bpfObjectPath);

  console.log(`Object name: ${obj.name}`);

  // List programs
  console.log("\nPrograms:");
  for (const prog of obj.programs()) {
    console.log(`  - ${prog.name} (section: ${prog.sectionName})`);
  }

  // List maps
  console.log("\nMaps:");
  for (const map of obj.maps()) {
    console.log(
      `  - ${map.name}: type=${map.type}, key=${map.keySize}B, value=${map.valueSize}B`
    );
  }

  // Load programs
  console.log("\nLoading BPF programs...");
  obj.load();

  // Get the XDP program (use first one, or specify by name)
  const prog = obj.program("xdp_pass_prog") || obj.programs()[0];
  if (!prog) {
    throw new Error("No XDP program found");
  }

  // Attach to interface
  console.log(`\nAttaching XDP program '${prog.name}' to ${ifaceName}...`);
  link = prog.attachXdp(ifaceName) as typeof link;
  console.log(`Attached! Link fd: ${(link as { fd: number }).fd}`);

  // Get the stats map
  const statsMap = obj.map("xdp_stats");
  if (!statsMap) {
    console.log("\nNo stats map found, program is running but no stats to display.");
  } else {
    console.log(`\nMonitoring XDP stats on ${ifaceName} (Ctrl+C to exit)...\n`);
  }

  // Previous values for rate calculation
  const prevCounts: bigint[] = [0n, 0n, 0n, 0n, 0n];
  let lastTime = Date.now();

  // Poll stats
  const readStats = () => {
    if (!statsMap) return;

    const now = Date.now();
    const deltaMs = now - lastTime;
    lastTime = now;

    console.log(`XDP Statistics for ${ifaceName}:`);

    for (let i = 0; i < XDP_ACTIONS.length; i++) {
      const key = Buffer.alloc(4);
      key.writeUInt32LE(i);

      const value = statsMap.lookup(key);
      if (value) {
        const count = value.readBigUInt64LE(0);
        const delta = count - prevCounts[i];
        const rate = deltaMs > 0 ? (Number(delta) * 1000) / deltaMs : 0;
        prevCounts[i] = count;

        console.log(
          `  ${XDP_ACTIONS[i].padEnd(14)} ${count.toString().padStart(12)} pkts  (${rate.toFixed(0).padStart(8)} pkt/s)`
        );
      }
    }
    console.log("---");
  };

  const interval = setInterval(readStats, 2000);

  // Cleanup handler
  const cleanup = () => {
    console.log("\nDetaching XDP program...");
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
