package lease

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/hackathon-raptors/warden/pkg/types"
)

func ComputeSHA256(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func ComputeHMAC(key []byte, data []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

func HashToolDefinition(tool types.ToolCapability) string {
	canonical := map[string]interface{}{
		"name":              tool.Name,
		"description":       tool.Description,
		"reads_untrusted":   tool.ReadsUntrusted,
		"touches_sensitive": tool.TouchesSensitive,
		"mutates_state":     tool.MutatesState,
	}
	if len(tool.ReadOnlyActions) > 0 {
		canonical["read_only_actions"] = tool.ReadOnlyActions
	}
	if tool.InputSchema != nil {
		canonical["input_schema"] = tool.InputSchema
	}
	bytes, err := CanonicalizeJSON(canonical)
	if err != nil {
		bytes, _ = json.Marshal(canonical)
	}
	return ComputeSHA256(bytes)
}
