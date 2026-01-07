# node-ebpf

Node.js bindings for libbpf - load and interact with eBPF programs.

## Requirements

- Linux kernel 5.8+
- Node.js 20+
- libbpf-dev
- clang (for compiling BPF programs)

## Installation

```bash
npm install node-ebpf
```

## Quick Start

```typescript
import { BpfObject, setLogCallback } from 'node-ebpf';

// Optional: Enable logging
setLogCallback((level, msg) => console.log(`[${level}] ${msg}`));

// Open and load BPF object file
const obj = BpfObject.open('./program.bpf.o');
obj.load();

// Get and attach program
const prog = obj.program('my_program');
const link = prog.attach();

// Work with maps
const map = obj.map('my_map');
map.update(keyBuffer, valueBuffer);
const value = map.lookup(keyBuffer);

// Cleanup
link.destroy();
obj.close();
```

## API

### BpfObject

- `BpfObject.open(path)` - Open a BPF object file
- `obj.load()` - Load programs into kernel
- `obj.program(name)` - Get a program by name
- `obj.map(name)` - Get a map by name
- `obj.close()` - Close and free resources

### BpfProgram

- `prog.attach()` - Auto-attach based on section name
- `prog.attachKprobe(func, isReturn?)` - Attach to kernel probe
- `prog.attachTracepoint(category, name)` - Attach to tracepoint
- `prog.attachXdp(ifname | ifindex)` - Attach XDP program
- `prog.attachRawTracepoint(name)` - Attach to raw tracepoint

### BpfMap

- `map.lookup(key)` - Lookup value by key
- `map.update(key, value, flags?)` - Update key-value pair
- `map.delete(key)` - Delete entry
- `map.entries()` - Iterate all entries

### BpfLink

- `link.destroy()` - Destroy link and detach program
- `link.detach()` - Detach without destroying
- `link.pin(path)` - Pin link to filesystem

## Examples

See the [examples](./examples) directory.

## License

Apache-2.0
