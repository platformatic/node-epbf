/**
 * execsnoop - Trace process executions using eBPF
 *
 * This example demonstrates:
 * - Loading a BPF program from a compiled object file
 * - Attaching to a tracepoint
 * - Reading events from a BPF hash map
 * - Graceful cleanup on exit
 *
 * Prerequisites:
 *   1. Compile the BPF program:
 *      cd examples/bpf && make execsnoop.bpf.o
 *   2. Run with root:
 *      sudo node examples/execsnoop.ts
 */

import { BpfObject, setLogCallback, getLibbpfVersion } from "../dist/index.js";

const TASK_COMM_LEN = 16;

interface ExecEvent {
  pid: number;
  ppid: number;
  uid: number;
  comm: string;
}

function parseEvent(buffer: Buffer): ExecEvent {
  return {
    pid: buffer.readUInt32LE(0),
    ppid: buffer.readUInt32LE(4),
    uid: buffer.readUInt32LE(8),
    comm: buffer
      .subarray(12, 12 + TASK_COMM_LEN)
      .toString("utf8")
      .replace(/\0/g, ""),
  };
}

async function main() {
  // Enable debug logging (optional)
  setLogCallback((level, message) => {
    if (level === 0) {
      // Only show warnings
      console.error(`[libbpf WARN] ${message}`);
    }
  });

  console.log(`node-ebpf execsnoop example`);
  console.log(`libbpf version: ${getLibbpfVersion()}`);
  console.log("");

  // Check for BPF object file
  const bpfPath = process.argv[2] || "./examples/bpf/execsnoop.bpf.o";

  let obj: InstanceType<typeof BpfObject> | null = null;
  let link: ReturnType<
    InstanceType<typeof BpfObject>["program"]
  > extends infer P
    ? P extends { attach: () => infer L }
      ? L
      : never
    : never;

  try {
    // Open and load BPF object
    console.log(`Loading BPF object: ${bpfPath}`);
    obj = BpfObject.open(bpfPath);

    console.log(`Object name: ${obj.name}`);
    console.log(`Programs: ${obj.programs().map((p) => p.name).join(", ")}`);
    console.log(`Maps: ${obj.maps().map((m) => m.name).join(", ")}`);

    // Load into kernel
    obj.load();
    console.log("BPF programs loaded into kernel");

    // Get the tracepoint program
    const prog = obj.program("tracepoint__syscalls__sys_enter_execve");
    if (!prog) {
      throw new Error("Program not found");
    }

    // Attach to tracepoint
    console.log("Attaching to tracepoint syscalls/sys_enter_execve...");
    link = prog.attachTracepoint("syscalls", "sys_enter_execve") as typeof link;
    console.log("Attached successfully!\n");

    // Get maps
    const eventsMap = obj.map("events");
    const countMap = obj.map("exec_count");

    if (!eventsMap || !countMap) {
      throw new Error("Required maps not found");
    }

    console.log("Monitoring process executions (Ctrl+C to exit)...\n");
    console.log("PID      UID      COMM");
    console.log("-------- -------- ----------------");

    const seenPids = new Set<number>();

    // Poll for events
    const pollInterval = setInterval(() => {
      // Read total count
      const countKey = Buffer.alloc(4);
      countKey.writeUInt32LE(0);
      const countVal = countMap.lookup(countKey);
      const totalCount = countVal ? countVal.readBigUInt64LE(0) : 0n;

      // Read events
      for (const [keyBuf, valueBuf] of eventsMap.entries()) {
        const pid = keyBuf.readUInt32LE(0);

        if (!seenPids.has(pid)) {
          seenPids.add(pid);
          const event = parseEvent(valueBuf);
          console.log(
            `${event.pid.toString().padStart(8)} ${event.uid.toString().padStart(8)} ${event.comm}`
          );
        }
      }
    }, 100);

    // Handle cleanup
    const cleanup = () => {
      console.log("\n\nCleaning up...");
      clearInterval(pollInterval);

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
    console.error("Error:", error);

    if (obj) {
      obj.close();
    }

    process.exit(1);
  }
}

main();
