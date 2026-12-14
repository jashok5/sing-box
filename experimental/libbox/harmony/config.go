package main

import (
	"bytes"
	"encoding/json"
	"fmt"
)

func checkReloadTUN(previous, next string) error {
	tunConfig := func(content string) []byte {
		var config struct {
			Inbounds []map[string]json.RawMessage `json:"inbounds"`
		}
		_ = json.Unmarshal([]byte(content), &config)
		for _, inbound := range config.Inbounds {
			var kind string
			_ = json.Unmarshal(inbound["type"], &kind)
			if kind == "tun" {
				encoded, _ := json.Marshal(inbound)
				return encoded
			}
		}
		return nil
	}
	if !bytes.Equal(tunConfig(previous), tunConfig(next)) {
		return fmt.Errorf("TUN configuration changed; recreate the system VPN and use SBStop/SBStart")
	}
	return nil
}

func platformConfig(content string) (string, error) {
	return platformConfigForStart(content, false)
}

func platformConfigForStart(content string, async bool) (string, error) {
	var config map[string]json.RawMessage
	if err := json.Unmarshal([]byte(content), &config); err != nil {
		return "", err
	}
	var inbounds []map[string]json.RawMessage
	if err := json.Unmarshal(config["inbounds"], &inbounds); err != nil {
		return "", fmt.Errorf("inbounds must contain one TUN: %w", err)
	}
	count := 0
	for _, inbound := range inbounds {
		var kind string
		_ = json.Unmarshal(inbound["type"], &kind)
		if kind == "tun" {
			count++
			inbound["stack"] = json.RawMessage(`"gvisor"`)
			if !async {
				inbound["auto_route"] = json.RawMessage(`false`)
			}
			inbound["auto_redirect"] = json.RawMessage(`false`)
		}
	}
	if count != 1 {
		return "", fmt.Errorf("expected exactly one platform TUN, got %d", count)
	}
	config["inbounds"], _ = json.Marshal(inbounds)
	data, err := json.Marshal(config)
	return string(data), err
}
