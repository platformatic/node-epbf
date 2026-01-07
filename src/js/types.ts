/**
 * BPF Map types supported by the kernel
 */
export const MapType = {
  HASH: 1,
  ARRAY: 2,
  PROG_ARRAY: 3,
  PERF_EVENT_ARRAY: 4,
  PERCPU_HASH: 5,
  PERCPU_ARRAY: 6,
  STACK_TRACE: 7,
  CGROUP_ARRAY: 8,
  LRU_HASH: 9,
  LRU_PERCPU_HASH: 10,
  LPM_TRIE: 11,
  ARRAY_OF_MAPS: 12,
  HASH_OF_MAPS: 13,
  DEVMAP: 14,
  SOCKMAP: 15,
  CPUMAP: 16,
  XSKMAP: 17,
  SOCKHASH: 18,
  CGROUP_STORAGE: 19,
  REUSEPORT_SOCKARRAY: 20,
  PERCPU_CGROUP_STORAGE: 21,
  QUEUE: 22,
  STACK: 23,
  SK_STORAGE: 24,
  DEVMAP_HASH: 25,
  STRUCT_OPS: 26,
  RINGBUF: 27,
  INODE_STORAGE: 28,
  TASK_STORAGE: 29,
  BLOOM_FILTER: 30,
} as const;

export type MapType = (typeof MapType)[keyof typeof MapType];

/**
 * BPF Program types
 */
export const ProgType = {
  UNSPEC: 0,
  SOCKET_FILTER: 1,
  KPROBE: 2,
  SCHED_CLS: 3,
  SCHED_ACT: 4,
  TRACEPOINT: 5,
  XDP: 6,
  PERF_EVENT: 7,
  CGROUP_SKB: 8,
  CGROUP_SOCK: 9,
  LWT_IN: 10,
  LWT_OUT: 11,
  LWT_XMIT: 12,
  SOCK_OPS: 13,
  SK_SKB: 14,
  CGROUP_DEVICE: 15,
  SK_MSG: 16,
  RAW_TRACEPOINT: 17,
  CGROUP_SOCK_ADDR: 18,
  LWT_SEG6LOCAL: 19,
  LIRC_MODE2: 20,
  SK_REUSEPORT: 21,
  FLOW_DISSECTOR: 22,
  CGROUP_SYSCTL: 23,
  RAW_TRACEPOINT_WRITABLE: 24,
  CGROUP_SOCKOPT: 25,
  TRACING: 26,
  STRUCT_OPS: 27,
  EXT: 28,
  LSM: 29,
  SK_LOOKUP: 30,
  SYSCALL: 31,
} as const;

export type ProgType = (typeof ProgType)[keyof typeof ProgType];

/**
 * Map update flags
 */
export const UpdateFlags = {
  /** Create new element or update existing */
  ANY: 0,
  /** Create new element only if it doesn't exist */
  NOEXIST: 1,
  /** Update existing element only */
  EXIST: 2,
} as const;

export type UpdateFlags = (typeof UpdateFlags)[keyof typeof UpdateFlags];

/**
 * libbpf strict mode flags
 */
export const StrictMode = {
  NONE: 0x00,
  ALL: 0xffffffff,
  CLEAN_PTRS: 0x01,
  DIRECT_ERRS: 0x02,
  SEC_NAME: 0x04,
  NO_OBJECT_LIST: 0x08,
  AUTO_RLIMIT_MEMLOCK: 0x10,
  MAP_DEFINITIONS: 0x20,
} as const;

export type StrictMode = (typeof StrictMode)[keyof typeof StrictMode];

/**
 * libbpf log levels
 */
export const LogLevel = {
  WARN: 0,
  INFO: 1,
  DEBUG: 2,
} as const;

export type LogLevel = (typeof LogLevel)[keyof typeof LogLevel];

/**
 * Log callback function type
 */
export type LogCallback = (level: LogLevel, message: string) => void;

/**
 * Native BpfObject interface (from addon)
 */
export interface NativeBpfObject {
  load(): void;
  close(): void;
  program(name: string): NativeBpfProgram | null;
  programs(): NativeBpfProgram[];
  map(name: string): NativeBpfMap | null;
  maps(): NativeBpfMap[];
  readonly name: string;
  readonly isLoaded: boolean;
}

/**
 * Native BpfMap interface (from addon)
 */
export interface NativeBpfMap {
  lookup(key: Buffer): Buffer | null;
  update(key: Buffer, value: Buffer, flags?: UpdateFlags): void;
  delete(key: Buffer): boolean;
  getNextKey(key?: Buffer | null): Buffer | null;
  readonly fd: number;
  readonly name: string;
  readonly type: MapType;
  readonly keySize: number;
  readonly valueSize: number;
  readonly maxEntries: number;
}

/**
 * Native BpfProgram interface (from addon)
 */
export interface NativeBpfProgram {
  attach(): NativeBpfLink;
  attachKprobe(funcName: string, retprobe?: boolean): NativeBpfLink;
  attachTracepoint(category: string, name: string): NativeBpfLink;
  attachXdp(ifindex: number | string): NativeBpfLink;
  attachRawTracepoint(name: string): NativeBpfLink;
  pin(path: string): void;
  unpin(path: string): void;
  setAutoload(value: boolean): void;
  readonly fd: number;
  readonly name: string;
  readonly type: ProgType;
  readonly sectionName: string;
  readonly autoload: boolean;
}

/**
 * Native BpfLink interface (from addon)
 */
export interface NativeBpfLink {
  destroy(): void;
  detach(): void;
  pin(path: string): void;
  unpin(): void;
  readonly fd: number;
  readonly isValid: boolean;
}

/**
 * Native addon exports
 */
/**
 * Ring buffer callback type
 */
export type RingBufferCallback = (data: Buffer) => void;

export interface NativeAddon {
  BpfObject: {
    new (): NativeBpfObject;
    open(path: string): NativeBpfObject;
    openBuffer(buffer: Buffer, name?: string): NativeBpfObject;
  };
  BpfMap: new () => NativeBpfMap;
  BpfProgram: new () => NativeBpfProgram;
  BpfLink: new () => NativeBpfLink;
  setLogCallback(callback: LogCallback | null | undefined): void;
  setStrictMode(mode: StrictMode): void;
  getLibbpfVersion(): string;
  probeProgType(type: ProgType): boolean;
  probeMapType(type: MapType): boolean;
  // Ring buffer functions
  ringBufferCreate(mapFd: number, callback: RingBufferCallback): unknown;
  ringBufferPoll(handle: unknown, timeoutMs: number): number;
  ringBufferConsume(handle: unknown): number;
  ringBufferEpollFd(handle: unknown): number;
  ringBufferStart(handle: unknown): void;
  ringBufferStop(handle: unknown): void;
  ringBufferClose(handle: unknown): void;
  MapType: typeof MapType;
  ProgType: typeof ProgType;
  UpdateFlags: typeof UpdateFlags;
  StrictMode: typeof StrictMode;
  AttachType: Record<string, number>;
}
