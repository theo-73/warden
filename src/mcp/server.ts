import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  CallToolResult
} from '@modelcontextprotocol/sdk/types.js';
import { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { GatekeeperProxy } from '../gatekeeper/proxy.js';

export interface WardenMcpServerOptions {
  name?: string;
  version?: string;
  defaultLeaseToken?: string;
}

/**
 * Warden MCP Server
 * Official Model Context Protocol (MCP) server wrapping Warden's Gatekeeper Proxy.
 * Enforces cryptographic capability leases, schema drift pinning, and circuit breakers
 * over standard MCP transports (Stdio, SSE, InMemory).
 */
export class WardenMcpServer {
  public readonly server: Server;
  public readonly proxy: GatekeeperProxy;
  public defaultLeaseToken?: string;

  constructor(proxy: GatekeeperProxy, options?: WardenMcpServerOptions) {
    this.proxy = proxy;
    this.defaultLeaseToken = options?.defaultLeaseToken || process.env.WARDEN_LEASE_TOKEN;

    this.server = new Server(
      {
        name: options?.name || 'warden-gatekeeper',
        version: options?.version || '2.0.0'
      },
      {
        capabilities: {
          tools: {}
        }
      }
    );

    this.setupHandlers();
  }

  private setupHandlers(): void {
    // 1. tools/list: MCP tool enumeration with Warden Capability introspection
    this.server.setRequestHandler(ListToolsRequestSchema, async () => {
      const tools = this.proxy.getRegisteredTools().map(t => ({
        name: t.name,
        description: t.description || `Warden governed capability: ${t.name}`,
        inputSchema: {
          type: 'object' as const,
          properties: {},
          additionalProperties: true
        }
      }));
      return { tools };
    });

    // 2. tools/call: Full fail-closed interception pipeline through GatekeeperProxy
    this.server.setRequestHandler(CallToolRequestSchema, async (request, extra): Promise<CallToolResult> => {
      const toolName = request.params.name;
      const rawArgs = request.params.arguments || {};

      // Separate metadata/lease tokens from user tool arguments
      const toolArgs: Record<string, unknown> = { ...rawArgs };
      let leaseToken: string | undefined = this.defaultLeaseToken;

      // Extract lease token from argument conventions or request metadata
      if (typeof toolArgs._lease_token === 'string') {
        leaseToken = toolArgs._lease_token as string;
        delete toolArgs._lease_token;
      } else if (typeof (request.params as any)._meta?.token === 'string') {
        leaseToken = (request.params as any)._meta.token;
      }

      // Generate request ID for audit tracking
      const requestId = `mcp-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;

      // Execute through the Gatekeeper interception pipeline
      const intercept = await this.proxy.handleRequest(
        {
          jsonrpc: '2.0',
          id: requestId,
          method: 'tools/call',
          params: {
            name: toolName,
            arguments: toolArgs
          }
        },
        leaseToken
      );

      if (!intercept.allowed) {
        const err = intercept.response.error;
        const errMsg = err?.message || 'Tool execution denied by Warden security harness';
        const errCode = err?.code ?? -32000;

        return {
          content: [
            {
              type: 'text' as const,
              text: `[WARDEN_SECURITY_HALT ${errCode}]: ${errMsg}`
            }
          ],
          isError: true
        };
      }

      // Successful execution formatted strictly to MCP CallToolResult specification
      const resultData = intercept.response.result;
      const resultText = typeof resultData === 'string'
        ? resultData
        : JSON.stringify(resultData, null, 2);

      return {
        content: [
          {
            type: 'text' as const,
            text: resultText
          }
        ],
        isError: false
      };
    });
  }

  /**
   * Connects this server to any standard MCP transport (Stdio, SSE, WebSocket, InMemory)
   */
  public async connect(transport: Transport): Promise<void> {
    await this.server.connect(transport);
  }

  /**
   * Closes the MCP server and disconnects active transports
   */
  public async close(): Promise<void> {
    await this.server.close();
  }

  /**
   * Creates an in-memory MCP Client paired directly to this server instance.
   * Enables zero-overhead in-process agents and end-to-end integration testing.
   */
  public async createLinkedClient(clientInfo?: { name: string; version: string }): Promise<Client> {
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await this.server.connect(serverTransport);

    const client = new Client(
      {
        name: clientInfo?.name || 'warden-agent-client',
        version: clientInfo?.version || '2.0.0'
      },
      {
        capabilities: {}
      }
    );

    await client.connect(clientTransport);
    return client;
  }
}
