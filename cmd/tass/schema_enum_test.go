package main

// D-27 guard: contract.schema.json block_on enum must contain exactly
// ["novel_capability"] and must NOT contain "contract_violation".
// Presence of "contract_violation" in block_on would open a bypass path
// (opt out of contract enforcement via the contract file itself).

import (
	"encoding/json"
	"testing"
)

func TestContractSchema_BlockOnEnum_D27(t *testing.T) {
	var root map[string]any
	if err := json.Unmarshal(contractSchemaJSON, &root); err != nil {
		t.Fatalf("parse contract schema JSON: %v", err)
	}

	// properties.enforcement.properties.block_on.items.enum
	props, ok := root["properties"].(map[string]any)
	if !ok {
		t.Fatalf("schema: missing top-level properties object")
	}
	enforcement, ok := props["enforcement"].(map[string]any)
	if !ok {
		t.Fatalf("schema: missing properties.enforcement")
	}
	enfProps, ok := enforcement["properties"].(map[string]any)
	if !ok {
		t.Fatalf("schema: missing properties.enforcement.properties")
	}
	blockOn, ok := enfProps["block_on"].(map[string]any)
	if !ok {
		t.Fatalf("schema: missing properties.enforcement.properties.block_on")
	}
	items, ok := blockOn["items"].(map[string]any)
	if !ok {
		t.Fatalf("schema: missing block_on.items")
	}
	enumRaw, ok := items["enum"].([]any)
	if !ok {
		t.Fatalf("schema: block_on.items.enum missing or not array; got %T", items["enum"])
	}

	enumVals := make([]string, 0, len(enumRaw))
	for _, v := range enumRaw {
		s, ok := v.(string)
		if !ok {
			t.Fatalf("schema: block_on.items.enum contains non-string %v (%T)", v, v)
		}
		enumVals = append(enumVals, s)
	}

	hasNovel := false
	for _, v := range enumVals {
		if v == "contract_violation" {
			t.Errorf("D-27 violation: contract.schema.json block_on enum must NOT contain \"contract_violation\" (opens contract-enforcement bypass path); enum=%v", enumVals)
		}
		if v == "novel_capability" {
			hasNovel = true
		}
	}
	if !hasNovel {
		t.Errorf("D-27 violation: contract.schema.json block_on enum must contain \"novel_capability\"; enum=%v", enumVals)
	}
}
