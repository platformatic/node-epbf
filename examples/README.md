# node-ebpf Examples

This directory contains example programs demonstrating how to use node-ebpf.

## Prerequisites

- Linux kernel 5.8+ (for modern BPF features)
- libbpf-dev installed
- clang (for compiling BPF programs)
- Node.js 20+
- Root privileges or CAP_BPF capability (for loading BPF programs)

## Examples

### simple.ts

A basic example that checks libbpf capabilities without requiring root or compiled BPF programs.

```bash
node examples/simple.ts
```

### execsnoop.ts

Traces process executions using a tracepoint. Requires the BPF program to be compiled first.

```bash
# Compile BPF program
cd examples/bpf && make execsnoop.bpf.o && cd ../..

# Run with root
sudo node examples/execsnoop.ts
```

### kprobe.ts

Demonstrates attaching to a kernel probe (kprobe) to trace function calls.

```bash
# Compile your BPF program first, then:
sudo node examples/kprobe.ts ./path/to/your.bpf.o
```

### xdp.ts

Demonstrates attaching an XDP program to a network interface.

```bash
# Compile BPF program
cd examples/bpf && make xdp_pass.bpf.o && cd ../..

# Run with root (replace eth0 with your interface)
sudo node examples/xdp.ts ./examples/bpf/xdp_pass.bpf.o eth0
```

## BPF Programs

The `bpf/` directory contains example BPF C programs:

- `execsnoop.bpf.c` - Traces process executions
- `xdp_pass.bpf.c` - Simple XDP program that passes/drops packets

### Compiling BPF Programs

```bash
cd examples/bpf
make
```

This requires:
- clang
- linux-headers (or kernel source)
- libbpf headers

## API Usage

### Basic Pattern

```typescript
import { BpfObject, setLogCallback } from 'node-ebpf';

// Optional: Enable logging
setLogCallback((level, msg) => console.log(`[${level}] ${msg}`));

// 1. Open BPF object file
const obj = BpfObject.open('./program.bpf.o');

// 2. Load programs into kernel
obj.load();

// 3. Get and attach program
const prog = obj.program('my_program');
const link = prog.attach();  // or attachKprobe(), attachTracepoint(), etc.

// 4. Work with maps
const map = obj.map('my_map');
const value = map.lookup(keyBuffer);
map.update(keyBuffer, valueBuffer);

// 5. Cleanup
link.destroy();
obj.close();
```

### Map Operations

```typescript
const map = obj.map('my_hash_map');

// Lookup
const key = Buffer.alloc(4);
key.writeUInt32LE(123);
const value = map.lookup(key);

// Update
const newValue = Buffer.alloc(8);
newValue.writeBigUInt64LE(42n);
map.update(key, newValue);

// Delete
map.delete(key);

// Iterate
for (const [k, v] of map.entries()) {
  console.log(k, v);
}
```

### Attach Types

```typescript
// Auto-detect based on section name
const link1 = prog.attach();

// Kprobe
const link2 = prog.attachKprobe('sys_execve');
const link3 = prog.attachKprobe('sys_execve', true);  // kretprobe

// Tracepoint
const link4 = prog.attachTracepoint('syscalls', 'sys_enter_open');

// XDP (by interface name or index)
const link5 = prog.attachXdp('eth0');
const link6 = prog.attachXdp(2);  // interface index

// Raw tracepoint
const link7 = prog.attachRawTracepoint('sched_switch');
```

## Troubleshooting

### "Operation not permitted"

You need root privileges or the CAP_BPF capability:

```bash
sudo node examples/execsnoop.ts
# or
sudo setcap cap_bpf+ep $(which node)
# or enable unprivileged BPF
sudo sysctl kernel.unprivileged_bpf_disabled=0
```

### "Failed to load BPF object"

- Ensure the .o file exists and was compiled correctly
- Check kernel version supports the BPF features used
- Enable libbpf logging to see detailed errors

### "Program type not supported"

Your kernel doesn't support the BPF program type. Check with:

```typescript
import { probeProgType, ProgType } from 'node-ebpf';
console.log(probeProgType(ProgType.KPROBE));  // true/false
```
