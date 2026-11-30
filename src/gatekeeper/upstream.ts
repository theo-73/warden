import { spawn, type ChildProcess } from 'node:child_process';
import { createInterface, type Interface } from 'node:readline';
import { hashToolDefinition } from '../lease/crypto.js';
import type { ToolCapability } from '../types.js';
import type { GatekeeperProxy } from './proxy.js';

const DEFAULT_INIT_TIMEOUT_MS = 5000;
const DEFAULT_CALL_TIMEOUT_MS = 15000;
const MAX_FRAME_BYTES = 1024 * 1024; // 1 MiB max stdout line

function minimalBaseEnv(): Record<string, string> {
  const allowKeys = [
    'PATH', 'Path', 'SYSTEMROOT', 'SystemRoot', 'COMSPEC', 'ComSpec',
    'WINDIR', 'TEMP', 'TMP', 'HOME', 'USERPROFILE', 'LANG', 'LC_ALL'
  ];
  const env: Record<string, string> = {};
  for (const key of allowKeys) {
    const val = process.env[key];
    if (val !== undefined && val !== '') {
      env[key] = val;
    }
  }
  return env;
}

export interface UpstreamToolCapabilityConfig {
  reads_untrusted?: boolean;
  touches_sensitive?: boolean;
  mutates_state?: boolean;
  read_only_actions?: string[];
  cost_cents?: number;
}

export interface UpstreamServerConfig {
  name: string;
  command: string;
  args?: string[];
  working_dir?: string;
  env?: Record<string, string>;
  timeout_ms?: number;
  capabilities?: Record<string, UpstreamToolCapabilityConfig>;
}

export interface WardenConfigFile {
  upstreams: UpstreamServerConfig[];
}

export class UpstreamClient {
  private _proc: ChildProcess | null = null;
  private _readline: Interface | null = null;
  private _pendingRequests = new Map<
    number | string,
    { resolve: (val: any) => void; reject: (err: any) => void; timer: ReturnType<typeof setTimeout> }
  >();
  private _nextId = 1;
  private _closed = false;

  constructor(public readonly config: UpstreamServerConfig) {}

  private _failAllPending(reason: string): void {
    for (const [id, entry] of this._pendingRequests.entries()) {
      clearTimeout(entry.timer);
      this._pendingRequests.delete(id);
      entry.reject(new Error(reason));
    }
  }

  public async connect(): Promise<void> {
    if (!this.config.command || !this.config.command.trim()) {
      throw new Error(`Upstream ${this.config.name} missing command executable`);
    }

    const args = this.config.args || [];
    this._proc = spawn(this.config.command, args, {
      cwd: this.config.working_dir || undefined,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...minimalBaseEnv(), ...(this.config.env || {}) }
    });

    if (!this._proc.stdin || !this._proc.stdout) {
      throw new Error(`Failed to initialize stdio for upstream server: ${this.config.name}`);
    }

    // Drain stderr with bound to prevent deadlocks
    if (this._proc.stderr) {
      let stderrBytes = 0;
      this._proc.stderr.on('data', (chunk: Buffer) => {
        stderrBytes += chunk.length;
        if (stderrBytes > 64 * 1024) {
          this._proc?.stderr?.destroy();
        }
      });
    }

    this._proc.on('exit', (code, signal) => {
      this._failAllPending(`Upstream ${this.config.name} exited (code=${code}, signal=${signal})`);
    });

    this._proc.on('error', (err) => {
      this._failAllPending(`Upstream ${this.config.name} process error: ${err.message}`);
    });

    this._readline = createInterface({
      input: this._proc.stdout,
      crlfDelay: Infinity
    });

    this._readline.on('line', (line) => {
      if (Buffer.byteLength(line, 'utf-8') > MAX_FRAME_BYTES) {
        this._failAllPending(`Upstream ${this.config.name} exceeded maximum frame size (${MAX_FRAME_BYTES} bytes)`);
        void this.close();
        return;
      }
      const trimmed = line.trim();
      if (!trimmed) return;
      try {
        const msg = JSON.parse(trimmed);
        if (msg.id !== undefined && this._pendingRequests.has(msg.id)) {
          const handler = this._pendingRequests.get(msg.id)!;
          clearTimeout(handler.timer);
          this._pendingRequests.delete(msg.id);
          if (msg.error) {
            handler.reject(new Error(msg.error.message || `RPC Error ${msg.error.code}`));
          } else {
            handler.resolve(msg.result);
          }
        }
      } catch {
        // Ignore malformed non-JSON lines on stdout
      }
    });

    // Bounded initialize handshake
    try {
      await this.call(
        'initialize',
        {
          protocolVersion: '2024-11-05',
          capabilities: {},
          clientInfo: { name: 'warden-proxy', version: '1.0.0' }
        },
        DEFAULT_INIT_TIMEOUT_MS
      );
    } catch (err) {
      await this.close();
      throw err;
    }

    this.notify('notifications/initialized', {});
  }

  public async listTools(): Promise<any[]> {
    const res = await this.call('tools/list', {});
    return res?.tools || [];
  }

  public async callTool(name: string, args: Record<string, unknown>): Promise<any> {
    return this.call('tools/call', { name, arguments: args });
  }

  public call(
    method: string,
    params: Record<string, unknown>,
    timeoutMs: number = this.config.timeout_ms || DEFAULT_CALL_TIMEOUT_MS
  ): Promise<any> {
    return new Promise((resolve, reject) => {
      if (this._closed || !this._proc || !this._proc.stdin || this._proc.killed) {
        return reject(new Error('Upstream process is not running'));
      }
      const id = this._nextId++;
      const timer = setTimeout(() => {
        if (this._pendingRequests.has(id)) {
          this._pendingRequests.delete(id);
          reject(new Error(`Upstream ${this.config.name} call "${method}" timed out after ${timeoutMs}ms`));
        }
      }, timeoutMs);

      this._pendingRequests.set(id, { resolve, reject, timer });
      const req = JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n';
      this._proc.stdin.write(req);
    });
  }

  public notify(method: string, params: Record<string, unknown>): void {
    if (this._closed || !this._proc || !this._proc.stdin) return;
    const notif = JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n';
    this._proc.stdin.write(notif);
  }

  public async close(): Promise<void> {
    if (this._closed) return;
    this._closed = true;
    if (this._readline) {
      this._readline.close();
      this._readline = null;
    }
    this._failAllPending('Upstream connection closed');
    if (this._proc) {
      const proc = this._proc;
      this._proc = null;
      await new Promise<void>((resolve) => {
        let settled = false;
        const done = () => {
          if (!settled) {
            settled = true;
            resolve();
          }
        };
        proc.once('exit', done);
        try {
          proc.kill('SIGKILL');
        } catch {
          done();
        }
        setTimeout(done, 500);
      });
    }
  }
}

export class UpstreamManager {
  private _clients: UpstreamClient[] = [];

  constructor(private _proxy: GatekeeperProxy) {}

  public async registerUpstreams(config: WardenConfigFile): Promise<number> {
    let totalTools = 0;
    for (const upstreamCfg of config.upstreams) {
      const client = new UpstreamClient(upstreamCfg);
      await client.connect();
      this._clients.push(client);

      const tools = await client.listTools();
      for (const t of tools) {
        const toolName = t.name;
        const customCap = upstreamCfg.capabilities?.[toolName];

        // Fail closed: require explicit reviewed risk metadata for every upstream tool
        if (
          !customCap ||
          typeof customCap.reads_untrusted !== 'boolean' ||
          typeof customCap.touches_sensitive !== 'boolean' ||
          typeof customCap.mutates_state !== 'boolean'
        ) {
          throw new Error(
            `Upstream tool "${toolName}" on "${upstreamCfg.name}" lacks complete reviewed risk metadata (fail-closed)`
          );
        }

        const cap: ToolCapability = {
          name: toolName,
          description: t.description || `Upstream tool from ${upstreamCfg.name}`,
          reads_untrusted: customCap.reads_untrusted,
          touches_sensitive: customCap.touches_sensitive,
          mutates_state: customCap.mutates_state,
          read_only_actions: customCap.read_only_actions,
          input_schema: t.inputSchema
        };
        cap.schema_hash = hashToolDefinition(cap);

        this._proxy.registerTool({
          capability: cap,
          cost_cents: customCap.cost_cents ?? 0,
          handler: async (args) => {
            return client.callTool(toolName, args);
          }
        });
        totalTools++;
      }
    }
    return totalTools;
  }

  public async close(): Promise<void> {
    for (const c of this._clients) {
      await c.close();
    }
    this._clients = [];
  }
}
