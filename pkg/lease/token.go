package lease

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hackathon-raptors/warden/pkg/types"
)

func generateUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func IssueLease(
	masterSecret string,
	allowedTools []string,
	budgetCents int64,
	ttlSeconds int64,
	toolHashes map[string]string,
) (*types.LeaseToken, error) {
	now := time.Now().UnixMilli()
	sortedTools := append([]string(nil), allowedTools...)
	sort.Strings(sortedTools)

	if toolHashes == nil {
		toolHashes = make(map[string]string)
	}

	payload := types.LeaseTokenPayload{
		LeaseID:          generateUUID(),
		OwnerPubkeyHash:  ComputeSHA256([]byte(masterSecret)),
		CreatedAt:        now,
		TTLSeconds:       ttlSeconds,
		SpendLimitCents:  budgetCents,
		AllowedTools:     sortedTools,
		ToolSchemaHashes: toolHashes,
		Caveats:          []types.Caveat{},
	}

	rootBytes, err := CanonicalizeJSON(map[string]interface{}{
		"lease_id":           payload.LeaseID,
		"owner_pubkey_hash":  payload.OwnerPubkeyHash,
		"created_at":         payload.CreatedAt,
		"ttl_seconds":        payload.TTLSeconds,
		"spend_limit_cents":  payload.SpendLimitCents,
		"allowed_tools":      payload.AllowedTools,
		"tool_schema_hashes": payload.ToolSchemaHashes,
	})
	if err != nil {
		return nil, err
	}

	rootHMAC := ComputeHMAC([]byte(masterSecret), rootBytes)

	token := &types.LeaseToken{
		Payload:   payload,
		HMACChain: rootHMAC,
	}
	token.Raw = SerializeToken(token)
	return token, nil
}

func marshalCaveatCanonical(c types.Caveat) ([]byte, error) {
	return CanonicalizeJSON(map[string]interface{}{
		"applied_at": c.AppliedAt,
		"applied_by": c.AppliedBy,
		"type":       c.Type,
		"value":      c.Value,
	})
}

func AppendCaveat(existing *types.LeaseToken, caveat types.Caveat) (*types.LeaseToken, error) {
	current := GetEffectivePermissions(existing)

	// Enforce Tighten-Only rule
	switch caveat.Type {
	case types.CaveatRestrictTools:
		var requested []string
		switch v := caveat.Value.(type) {
		case []string:
			requested = v
		case []interface{}:
			for _, item := range v {
				requested = append(requested, fmt.Sprint(item))
			}
		case string:
			requested = []string{v}
		}
		for _, tool := range requested {
			if !current.AllowedTools[tool] {
				return nil, fmt.Errorf("tighten-only violation: cannot grant tool '%s' not present in parent lease", tool)
			}
		}

	case types.CaveatLowerBudget:
		var newBudget int64
		switch v := caveat.Value.(type) {
		case int64:
			newBudget = v
		case float64:
			newBudget = int64(v)
		case int:
			newBudget = int64(v)
		default:
			return nil, fmt.Errorf("invalid budget caveat value type")
		}
		if newBudget < 0 {
			return nil, fmt.Errorf("tighten-only violation: budget caveat cannot be negative (%dc)", newBudget)
		}
		if newBudget > current.SpendLimitCents {
			return nil, fmt.Errorf("tighten-only violation: cannot raise budget from %dc to %dc", current.SpendLimitCents, newBudget)
		}

	case types.CaveatShortenExpiry:
		var newTTL int64
		switch v := caveat.Value.(type) {
		case int64:
			newTTL = v
		case float64:
			newTTL = int64(v)
		case int:
			newTTL = int64(v)
		default:
			return nil, fmt.Errorf("invalid TTL caveat value type")
		}
		if newTTL <= 0 {
			return nil, fmt.Errorf("tighten-only violation: TTL caveat must be positive (%ds)", newTTL)
		}
		newExpiry := existing.Payload.CreatedAt + (newTTL * 1000)
		if newExpiry > current.ExpiryTimestampMs {
			return nil, fmt.Errorf("tighten-only violation: cannot extend lease expiry")
		}
	}

	caveatBytes, err := marshalCaveatCanonical(caveat)
	if err != nil {
		return nil, err
	}

	caveatHMAC := ComputeHMAC([]byte(existing.HMACChain), caveatBytes)

	updatedPayload := existing.Payload
	clonedCaveats := make([]types.Caveat, len(existing.Payload.Caveats), len(existing.Payload.Caveats)+1)
	copy(clonedCaveats, existing.Payload.Caveats)
	updatedPayload.Caveats = append(clonedCaveats, caveat)

	updatedToken := &types.LeaseToken{
		Payload:   updatedPayload,
		HMACChain: caveatHMAC,
	}
	updatedToken.Raw = SerializeToken(updatedToken)
	return updatedToken, nil
}

func GetEffectivePermissions(token *types.LeaseToken) types.EffectivePermissions {
	p := token.Payload
	tools := make(map[string]bool)
	for _, t := range p.AllowedTools {
		tools[t] = true
	}

	spendLimit := p.SpendLimitCents
	expiry := p.CreatedAt + (p.TTLSeconds * 1000)
	readOnly := false

	for _, c := range p.Caveats {
		switch c.Type {
		case types.CaveatRestrictTools:
			subset := make(map[string]bool)
			switch v := c.Value.(type) {
			case []string:
				for _, item := range v {
					subset[item] = true
				}
			case []interface{}:
				for _, item := range v {
					subset[fmt.Sprint(item)] = true
				}
			case string:
				subset[v] = true
			}
			newTools := make(map[string]bool)
			for t := range tools {
				if subset[t] {
					newTools[t] = true
				}
			}
			tools = newTools

		case types.CaveatLowerBudget:
			var b int64
			switch v := c.Value.(type) {
			case int64:
				b = v
			case float64:
				b = int64(v)
			case int:
				b = int64(v)
			}
			if b < spendLimit {
				spendLimit = b
			}

		case types.CaveatShortenExpiry:
			var ttl int64
			switch v := c.Value.(type) {
			case int64:
				ttl = v
			case float64:
				ttl = int64(v)
			case int:
				ttl = int64(v)
			}
			cExpiry := p.CreatedAt + (ttl * 1000)
			if cExpiry < expiry {
				expiry = cExpiry
			}

		case types.CaveatSetReadOnly:
			readOnly = true
		}
	}

	return types.EffectivePermissions{
		AllowedTools:      tools,
		SpendLimitCents:   spendLimit,
		ExpiryTimestampMs: expiry,
		IsReadOnly:        readOnly,
	}
}

func VerifyLease(token *types.LeaseToken, masterSecret string) (bool, string, *types.EffectivePermissions) {
	expectedOwnerHash := ComputeSHA256([]byte(masterSecret))
	if !hmac.Equal([]byte(token.Payload.OwnerPubkeyHash), []byte(expectedOwnerHash)) {
		return false, "owner signature does not match master secret", nil
	}

	p := token.Payload
	rootBytes, err := CanonicalizeJSON(map[string]interface{}{
		"lease_id":           p.LeaseID,
		"owner_pubkey_hash":  p.OwnerPubkeyHash,
		"created_at":         p.CreatedAt,
		"ttl_seconds":        p.TTLSeconds,
		"spend_limit_cents":  p.SpendLimitCents,
		"allowed_tools":      p.AllowedTools,
		"tool_schema_hashes": p.ToolSchemaHashes,
	})
	if err != nil {
		return false, "failed to marshal root payload", nil
	}

	rollingHMAC := ComputeHMAC([]byte(masterSecret), rootBytes)

	for _, c := range p.Caveats {
		cBytes, err := marshalCaveatCanonical(c)
		if err != nil {
			return false, "failed to marshal caveat", nil
		}
		rollingHMAC = ComputeHMAC([]byte(rollingHMAC), cBytes)
	}

	if !hmac.Equal([]byte(rollingHMAC), []byte(token.HMACChain)) {
		return false, "HMAC caveat chain verification failed (tampering detected)", nil
	}

	effective := GetEffectivePermissions(token)
	if time.Now().UnixMilli() > effective.ExpiryTimestampMs {
		return false, "lease token has expired", &effective
	}

	return true, "", &effective
}

func SerializeToken(token *types.LeaseToken) string {
	pBytes, _ := json.Marshal(token.Payload)
	pB64 := base64.RawURLEncoding.EncodeToString(pBytes)
	hB64 := base64.RawURLEncoding.EncodeToString([]byte(token.HMACChain))
	return pB64 + "." + hB64
}

func DeserializeToken(raw string) (*types.LeaseToken, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid wire format for LeaseToken")
	}

	pBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}

	if err := ValidateJSONSafety(pBytes, 16); err != nil {
		return nil, fmt.Errorf("unsafe JSON in lease payload: %w", err)
	}

	var payload types.LeaseTokenPayload
	if err := json.Unmarshal(pBytes, &payload); err != nil {
		return nil, err
	}

	if payload.LeaseID == "" || payload.TTLSeconds <= 0 || payload.SpendLimitCents < 0 || payload.CreatedAt <= 0 {
		return nil, fmt.Errorf("invalid lease payload: parameters out of bounds")
	}

	hBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}

	return &types.LeaseToken{
		Payload:   payload,
		HMACChain: string(hBytes),
		Raw:       raw,
	}, nil
}
