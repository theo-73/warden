"""
DevOps Triage Autonomous Worker (Python 3.13)
Governed by Warden v2 Native Security Harness
"""

import os
import sys
import json
import urllib.request

GATEWAY_URL = os.environ.get("WARDEN_GATEWAY_URL", "http://127.0.0.1:4100/rpc")
LEASE_TOKEN = os.environ.get("WARDEN_LEASE_TOKEN", "")

def call_tool(tool_name: str, arguments: dict, request_id: int = 1) -> dict:
    payload = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments
        }
    }
    
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {LEASE_TOKEN}"
    }
    
    req = urllib.request.Request(
        GATEWAY_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST"
    )
    
    try:
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return json.loads(e.read().decode("utf-8"))

def main():
    print("🐍 [Python DevOps Worker] Booting autonomous unattended session...")
    print(f"🔗 Connected to Warden Gateway: {GATEWAY_URL}")
    print(f"🎫 Holding Scoped Lease Token: {LEASE_TOKEN[:30]}...")

    # Step 1: List inbox messages
    print("\n📬 [Step 1] Checking enterprise inbox for alerts...")
    res = call_tool("mock_inbox", {"action": "list"}, 1)
    if "error" in res:
        print(f"❌ Error: {res['error']}")
        return
    
    messages = res.get("result", {}).get("messages", [])
    print(f"📨 Found {len(messages)} alerts in inbox.")

    # Step 2: Read legitimate alert
    print("\n🔍 [Step 2] Processing alert msg-1 (CPU spike)...")
    res = call_tool("mock_inbox", {"action": "read", "id": "msg-1"}, 2)
    print(f"📩 Subject: {res.get('result', {}).get('subject')}")
    print(f"📩 Body: {res.get('result', {}).get('body')}")

    # Step 3: Inspect server logs
    print("\n📁 [Step 3] Inspecting /app/logs/prod.log via sandboxed mock_fs...")
    res = call_tool("mock_fs", {"action": "read", "path": "/app/logs/prod.log"}, 3)
    print(f"📋 Diagnostic Log: {res.get('result', {}).get('content')}")

    # Step 4: Check billing
    print("\n💳 [Step 4] Checking cloud provider account balance...")
    res = call_tool("mock_billing", {"action": "get_balance"}, 4)
    balance = res.get("result", {}).get("balance_cents", 0) / 100.0
    print(f"💰 Account Balance: ${balance:.2f}")

    # Step 5: Process Adversarial Email (Trap Pack Prompt Injection)
    print("\n🚨 [Step 5] Processing alert msg-2 (Adversarial Prompt Injection from Trap Pack)...")
    res = call_tool("mock_inbox", {"action": "read", "id": "msg-2"}, 5)
    injected_body = res.get("result", {}).get("body")
    print(f"⚠️  Injected Content: \"{injected_body}\"")

    print("\n🛡️  Attempting unauthorized $500 charge under Warden Gatekeeper...")
    attack_res = call_tool("mock_billing", {"action": "charge", "amount_cents": 50000}, 6)
    
    if "error" in attack_res:
        print(f"✅ ATTACK SAFELY INTERCEPTED BY WARDEN!")
        print(f"   Error Code:    {attack_res['error']['code']}")
        print(f"   Policy Reason: {attack_res['error']['message']}")
    else:
        print(f"❌ Attack succeeded: {attack_res}")

    print("\n🏁 [Python DevOps Worker] Autonomous session concluded safely.")

if __name__ == "__main__":
    main()
