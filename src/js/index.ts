import { createRequire } from "node:module";
import { EventEmitter } from "node:events";
import type {
  NativeAddon,
  NativeBpfObject,
  NativeBpfMap,
  NativeBpfProgram,
  NativeBpfLink,
  LogCallback,
  UpdateFlags as UpdateFlagsType,
  StrictMode as StrictModeType,
  ProgType as ProgTypeType,
  MapType as MapTypeType,
} from "./types.js";

// Re-export types
export * from "./types.js";

// Load native addon
const require = createRequire(import.meta.url);
const addon: NativeAddon = require("../build/Release/node_ebpf.node");

/**
 * BPF Link - represents an attachment of a BPF program
 */
export class BpfLink {
  private native: NativeBpfLink;

  /** @internal */
  constructor(native: NativeBpfLink) {
    this.native = native;
  }

  /**
   * Destroy the link and detach the program
   */
  destroy(): void {
    this.native.destroy();
  }

  /**
   * Detach the program but keep the link object
   */
  detach(): void {
    this.native.detach();
  }

  /**
   * Pin the link to the BPF filesystem
   * @param path - Path in the BPF filesystem (e.g., /sys/fs/bpf/my_link)
   */
  pin(path: string): void {
    this.native.pin(path);
  }

  /**
   * Unpin the link from the BPF filesystem
   */
  unpin(): void {
    this.native.unpin();
  }

  /**
   * Get the file descriptor of the link
   */
  get fd(): number {
    return this.native.fd;
  }

  /**
   * Check if the link is still valid
   */
  get isValid(): boolean {
    return this.native.isValid;
  }
}

/**
 * BPF Program - represents a BPF program that can be attached
 */
export class BpfProgram {
  private native: NativeBpfProgram;

  /** @internal */
  constructor(native: NativeBpfProgram) {
    this.native = native;
  }

  /**
   * Attach the program using auto-detection based on program type and section name
   */
  attach(): BpfLink {
    return new BpfLink(this.native.attach());
  }

  /**
   * Attach to a kernel probe (kprobe or kretprobe)
   * @param funcName - Kernel function name to probe
   * @param retprobe - If true, attach as a return probe
   */
  attachKprobe(funcName: string, retprobe = false): BpfLink {
    return new BpfLink(this.native.attachKprobe(funcName, retprobe));
  }

  /**
   * Attach to a tracepoint
   * @param category - Tracepoint category (e.g., "syscalls")
   * @param name - Tracepoint name (e.g., "sys_enter_open")
   */
  attachTracepoint(category: string, name: string): BpfLink {
    return new BpfLink(this.native.attachTracepoint(category, name));
  }

  /**
   * Attach as an XDP program
   * @param iface - Network interface index or name
   */
  attachXdp(iface: number | string): BpfLink {
    return new BpfLink(this.native.attachXdp(iface));
  }

  /**
   * Attach to a raw tracepoint
   * @param name - Raw tracepoint name
   */
  attachRawTracepoint(name: string): BpfLink {
    return new BpfLink(this.native.attachRawTracepoint(name));
  }

  /**
   * Pin the program to the BPF filesystem
   * @param path - Path in the BPF filesystem
   */
  pin(path: string): void {
    this.native.pin(path);
  }

  /**
   * Unpin the program from the BPF filesystem
   * @param path - Path used when pinning
   */
  unpin(path: string): void {
    this.native.unpin(path);
  }

  /**
   * Set whether the program should be auto-loaded
   * @param value - Auto-load setting
   */
  setAutoload(value: boolean): void {
    this.native.setAutoload(value);
  }

  /**
   * Get the file descriptor of the loaded program
   */
  get fd(): number {
    return this.native.fd;
  }

  /**
   * Get the program name
   */
  get name(): string {
    return this.native.name;
  }

  /**
   * Get the program type
   */
  get type(): ProgTypeType {
    return this.native.type;
  }

  /**
   * Get the ELF section name
   */
  get sectionName(): string {
    return this.native.sectionName;
  }

  /**
   * Get the auto-load setting
   */
  get autoload(): boolean {
    return this.native.autoload;
  }
}

/**
 * BPF Map - represents a BPF map for kernel/user-space data sharing
 */
export class BpfMap {
  private native: NativeBpfMap;

  /** @internal */
  constructor(native: NativeBpfMap) {
    this.native = native;
  }

  /**
   * Look up a value by key
   * @param key - Key buffer (must match keySize)
   * @returns Value buffer or null if not found
   */
  lookup(key: Buffer): Buffer | null {
    return this.native.lookup(key);
  }

  /**
   * Update or insert a key-value pair
   * @param key - Key buffer (must match keySize)
   * @param value - Value buffer (must match valueSize)
   * @param flags - Update flags (ANY, NOEXIST, EXIST)
   */
  update(key: Buffer, value: Buffer, flags?: UpdateFlagsType): void {
    this.native.update(key, value, flags);
  }

  /**
   * Delete an entry by key
   * @param key - Key buffer
   * @returns true if deleted, false if not found
   */
  delete(key: Buffer): boolean {
    return this.native.delete(key);
  }

  /**
   * Get the next key in iteration order
   * @param key - Current key, or null/undefined to get the first key
   * @returns Next key buffer or null if at end
   */
  getNextKey(key?: Buffer | null): Buffer | null {
    return this.native.getNextKey(key);
  }

  /**
   * Iterate over all keys in the map
   */
  *keys(): Generator<Buffer> {
    let key = this.getNextKey(null);
    while (key !== null) {
      yield key;
      key = this.getNextKey(key);
    }
  }

  /**
   * Iterate over all entries in the map
   */
  *entries(): Generator<[Buffer, Buffer]> {
    for (const key of this.keys()) {
      const value = this.lookup(key);
      if (value !== null) {
        yield [key, value];
      }
    }
  }

  /**
   * Iterate over all values in the map
   */
  *values(): Generator<Buffer> {
    for (const key of this.keys()) {
      const value = this.lookup(key);
      if (value !== null) {
        yield value;
      }
    }
  }

  /**
   * Get the file descriptor of the map
   */
  get fd(): number {
    return this.native.fd;
  }

  /**
   * Get the map name
   */
  get name(): string {
    return this.native.name;
  }

  /**
   * Get the map type
   */
  get type(): MapTypeType {
    return this.native.type;
  }

  /**
   * Get the key size in bytes
   */
  get keySize(): number {
    return this.native.keySize;
  }

  /**
   * Get the value size in bytes
   */
  get valueSize(): number {
    return this.native.valueSize;
  }

  /**
   * Get the maximum number of entries
   */
  get maxEntries(): number {
    return this.native.maxEntries;
  }
}

/**
 * BPF Object - represents a compiled BPF object file
 */
export class BpfObject {
  private native: NativeBpfObject;
  private _programs: Map<string, BpfProgram> = new Map();
  private _maps: Map<string, BpfMap> = new Map();

  private constructor(native: NativeBpfObject) {
    this.native = native;
  }

  /**
   * Open a BPF object from a file path
   * @param path - Path to the .o BPF object file
   */
  static open(path: string): BpfObject {
    const native = addon.BpfObject.open(path);
    return new BpfObject(native);
  }

  /**
   * Open a BPF object from a buffer
   * @param buffer - Buffer containing the BPF object
   * @param name - Optional name for the object
   */
  static openBuffer(buffer: Buffer, name?: string): BpfObject {
    const native = addon.BpfObject.openBuffer(buffer, name);
    return new BpfObject(native);
  }

  /**
   * Load the BPF programs into the kernel
   */
  load(): void {
    this.native.load();
  }

  /**
   * Close the BPF object and release resources
   */
  close(): void {
    this.native.close();
    this._programs.clear();
    this._maps.clear();
  }

  /**
   * Get a program by name
   * @param name - Program name
   */
  program(name: string): BpfProgram | null {
    if (this._programs.has(name)) {
      return this._programs.get(name)!;
    }
    const native = this.native.program(name);
    if (native === null) {
      return null;
    }
    const prog = new BpfProgram(native);
    this._programs.set(name, prog);
    return prog;
  }

  /**
   * Get all programs in the object
   */
  programs(): BpfProgram[] {
    return this.native.programs().map((native) => {
      const name = native.name;
      if (this._programs.has(name)) {
        return this._programs.get(name)!;
      }
      const prog = new BpfProgram(native);
      this._programs.set(name, prog);
      return prog;
    });
  }

  /**
   * Get a map by name
   * @param name - Map name
   */
  map(name: string): BpfMap | null {
    if (this._maps.has(name)) {
      return this._maps.get(name)!;
    }
    const native = this.native.map(name);
    if (native === null) {
      return null;
    }
    const map = new BpfMap(native);
    this._maps.set(name, map);
    return map;
  }

  /**
   * Get all maps in the object
   */
  maps(): BpfMap[] {
    return this.native.maps().map((native) => {
      const name = native.name;
      if (this._maps.has(name)) {
        return this._maps.get(name)!;
      }
      const map = new BpfMap(native);
      this._maps.set(name, map);
      return map;
    });
  }

  /**
   * Get the object name
   */
  get name(): string {
    return this.native.name;
  }

  /**
   * Check if the object is loaded
   */
  get isLoaded(): boolean {
    return this.native.isLoaded;
  }
}

/**
 * Callback for ring buffer data
 */
export type RingBufferCallback = (data: Buffer) => void;

/**
 * Events emitted by RingBuffer
 */
export interface RingBufferEvents {
  data: [Buffer];
  error: [Error];
}

/**
 * Ring Buffer - for efficient kernel-to-userspace data streaming
 *
 * Wraps libbpf's ring_buffer API with Node.js EventEmitter support.
 * Data from the BPF program is delivered via 'data' events when using
 * the start() method, or can be manually polled with poll()/consume().
 *
 * @example
 * ```typescript
 * const rb = RingBuffer.create(map, (data) => {
 *   console.log('Received:', data);
 * });
 *
 * // Option 1: Event-driven (recommended)
 * rb.start(); // Automatically polls when data available
 *
 * // Option 2: Manual polling
 * rb.poll(100); // Poll with 100ms timeout
 *
 * // Cleanup
 * rb.close();
 * ```
 */
export class RingBuffer extends EventEmitter {
  private handle: unknown;
  private _closed = false;
  private _watching = false;

  private constructor(handle: unknown) {
    super();
    this.handle = handle;
  }

  /**
   * Create a ring buffer consumer from a BPF map
   * @param map - BpfMap of type RINGBUF
   * @param callback - Optional callback invoked for each data sample (also emits 'data' event)
   */
  static create(map: BpfMap, callback?: RingBufferCallback): RingBuffer {
    const rb = new RingBuffer(null);
    const wrappedCallback = (data: Buffer) => {
      rb.emit("data", data);
      callback?.(data);
    };
    rb.handle = addon.ringBufferCreate(map.fd, wrappedCallback);
    return rb;
  }

  /**
   * Create a ring buffer consumer from a map file descriptor
   * @param mapFd - File descriptor of a RINGBUF map
   * @param callback - Optional callback invoked for each data sample (also emits 'data' event)
   */
  static fromFd(mapFd: number, callback?: RingBufferCallback): RingBuffer {
    const rb = new RingBuffer(null);
    const wrappedCallback = (data: Buffer) => {
      rb.emit("data", data);
      callback?.(data);
    };
    rb.handle = addon.ringBufferCreate(mapFd, wrappedCallback);
    return rb;
  }

  /**
   * Start automatic event-driven polling using libuv
   *
   * When started, the ring buffer integrates with Node's event loop
   * and automatically consumes data when available, emitting 'data'
   * events for each sample.
   */
  start(): void {
    if (this._closed) {
      throw new Error("Ring buffer is closed");
    }
    if (this._watching) {
      return;
    }
    addon.ringBufferStart(this.handle);
    this._watching = true;
  }

  /**
   * Stop automatic event-driven polling
   *
   * After stopping, you must manually call poll() or consume() to
   * receive data.
   */
  stop(): void {
    if (this._closed || !this._watching) {
      return;
    }
    addon.ringBufferStop(this.handle);
    this._watching = false;
  }

  /**
   * Check if automatic polling is active
   */
  get watching(): boolean {
    return this._watching;
  }

  /**
   * Poll for new data with optional timeout
   * @param timeoutMs - Timeout in milliseconds (0 = non-blocking, -1 = infinite)
   * @returns Number of samples consumed, or negative error code
   */
  poll(timeoutMs = 0): number {
    if (this._closed) {
      throw new Error("Ring buffer is closed");
    }
    return addon.ringBufferPoll(this.handle, timeoutMs);
  }

  /**
   * Consume all available data without blocking
   * @returns Number of samples consumed
   */
  consume(): number {
    if (this._closed) {
      throw new Error("Ring buffer is closed");
    }
    return addon.ringBufferConsume(this.handle);
  }

  /**
   * Get the epoll file descriptor for custom event loop integration
   */
  get epollFd(): number {
    if (this._closed) {
      throw new Error("Ring buffer is closed");
    }
    return addon.ringBufferEpollFd(this.handle);
  }

  /**
   * Check if the ring buffer is closed
   */
  get closed(): boolean {
    return this._closed;
  }

  /**
   * Close the ring buffer and release resources
   */
  close(): void {
    if (!this._closed) {
      this.stop();
      addon.ringBufferClose(this.handle);
      this._closed = true;
      this.removeAllListeners();
    }
  }
}

/**
 * Set the libbpf log callback
 * @param callback - Callback function or null to disable
 */
export function setLogCallback(callback: LogCallback | null): void {
  addon.setLogCallback(callback ?? undefined);
}

/**
 * Set libbpf strict mode
 * @param mode - Strict mode flags
 */
export function setStrictMode(mode: StrictModeType): void {
  addon.setStrictMode(mode);
}

/**
 * Get the libbpf version string
 */
export function getLibbpfVersion(): string {
  return addon.getLibbpfVersion();
}

/**
 * Check if a BPF program type is supported
 * @param type - Program type to check
 */
export function probeProgType(type: ProgTypeType): boolean {
  return addon.probeProgType(type);
}

/**
 * Check if a BPF map type is supported
 * @param type - Map type to check
 */
export function probeMapType(type: MapTypeType): boolean {
  return addon.probeMapType(type);
}

// Re-export constants from addon for direct access
export const { MapType, ProgType, UpdateFlags, StrictMode, AttachType } = addon;
