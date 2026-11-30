import { spawn, type ChildProcess } from 'node:child_process';
import { createInterface, type Interface } from 'node:readline';
import { computeSha256, canonicalizeJson } from '../lease/crypto.js';
import type { ToolCapability } from '../types.js';
import type { GatekeeperProxy } from './proxy.js';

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
  env?: Record<string, string>;
  capabilities?: Record<string, UpstreamToolCapabilityConfig>;
}

export interface WardenConfigFile {
  upstreams: UpstreamServerConfig[];
}

export class UpstreamClient {
  private _proc: ChildProcess | null = null;
  private _readline: Interface | null = null;
  private _pendingRequests = new Map<number | string, { resolve: (val: any) => void; reject: (err: any) => void }>();
  private _nextId = 1;

  constructor(public readonly config: UpstreamServerConfig) {}

  public async connect(): Promise<void> {
    const args = this.config.args || [];
    this._proc = spawn(this.config.command, args, {
      stdio: ['pipe', 'pipe', 'inherit'],
      env: { ...process.env, ...(this.config.env || {}) }
    });

    if (!this._proc.stdin || !this._proc.stdout) {
      throw new Error(`Failed to initialize stdio for upstream server: ${this.config.name}`);
    }

    this._readline = createInterface({
      input: this._proc.stdout,
      crlfDelay: Infinity
    });

    this._readline.on('line', (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      try {
        const msg = JSON.parse(trimmed);
        if (msg.id !== undefined && this._pendingRequests.has(msg.id)) {
          const handler = this._pendingRequests.get(msg.id)!;
          this._pendingRequests.delete(msg.id);
          if (msg.error) {
            handler.reject(new Error(msg.error.message || `RPC Error ${msg.error.code}`));
          } else {
            handler.resolve(msg.result);
          }
        }
      } catch {}
    });

    // 1. Send initialize handshake
    await this.call('initialize', {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: { name: 'warden-proxy', version: '1.0.0' }
    });

    // 2. Send notifications/initialized
    this.notify('notifications/initialized', {});
  }

  public async listTools(): Promise<any[]> {
    const res = await this.call('tools/list', {});
    return res?.tools || [];
  }

  public async callTool(name: string, args: Record<string, unknown>): Promise<any> {
    return this.call('tools/call', { name, arguments: args });
  }

  public call(method: string, params: Record<string, unknown>): Promise<any> {
    return new Promise((resolve, reject) => {
      if (!this._proc || !this._proc.stdin) {
        return reject(new Error('Upstream process is not running'));
      }
      const id = this._nextId++;
      this._pendingRequests.set(id, { resolve, reject });
      const req = JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n';
      this._proc.stdin.write(req);
    });
  }

  public notify(method: string, params: Record<string, unknown>): void {
    if (!this._proc || !this._proc.stdin) return;
    const notif = JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n';
    this._proc.stdin.write(notif);
  }

  public async close(): Promise<void> {
    if (this._readline) this._readline.close();
    if (this._proc) {
      this._proc.kill();
      this._proc = null;
    }
    for (const [, { reject }] of this._pendingRequests.entries()) {
      reject(new Error('Upstream connection closed'));
    }
    this._pendingRequests.clear();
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
        const customCap = upstreamCfg.capabilities?.[toolName] || {};

        const cap: ToolCapability = {
          name: toolName,
          description: t.description || `Upstream tool from ${upstreamCfg.name}`,
          reads_untrusted: customCap.reads_untrusted ?? false,
          touches_sensitive: customCap.touches_sensitive ?? false,
          mutates_state: customCap.mutates_state ?? true,
          read_only_actions: customCap.read_only_actions,
          input_schema: t.inputSchema,
          schema_hash: computeSha256(canonicalizeJson(t))
        };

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
