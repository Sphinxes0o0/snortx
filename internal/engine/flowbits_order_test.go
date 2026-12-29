package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/user/snortx/internal/packets"
	"github.com/user/snortx/internal/rules"
)

func TestFlowbitsInFileOrder(t *testing.T) {
	dir := t.TempDir()
	sender, err := packets.NewSender(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sender.Close)
	eng, err := New(EngineConfig{Generator: packets.NewGenerator(), Sender: sender, WorkerCount: 8})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := rules.NewParser().ParseMulti(`alert tcp any any -> any any (content:"one"; flowbits:set,ready; sid:1;)
alert udp any any -> any any (content:"independent"; sid:2;)
alert tcp any any -> any any (content:"two"; flowbits:isset,ready; flowbits:toggle,ready; sid:3;)
alert tcp any any -> any any (content:"three"; flowbits:isnotset,ready; flowbits:set,ready; sid:4;)
alert tcp any any -> any any (content:"four"; flowbits:isset,ready; flowbits:unset,ready; sid:5;)
alert tcp any any -> any any (content:"five"; flowbits:isnotset,ready; flowbits:set,ready; sid:6;)`)
	if err != nil || len(parsed.Rules) != 6 || len(parsed.Errors) != 0 {
		t.Fatalf("parse failed: %v, result: %+v", err, parsed)
	}
	for range 10 {
		result, err := eng.Run(parsed.Rules)
		if err != nil || result.SuccessCount != 6 || result.FailureCount != 0 {
			t.Fatalf("unexpected result: %+v, err: %v", result, err)
		}
	}
	// A new run must not inherit the final set from the previous run.
	result, err := eng.Run(parsed.Rules[2:3])
	if err != nil || result.FailureCount != 1 || result.Results[0].Error != "flowbit condition not met" {
		t.Fatalf("flowbit leaked between runs: %+v, err: %v", result, err)
	}
	// A failed capture must not make a dependent rule succeed.
	if err := os.Remove(filepath.Join(dir, "rule_1.pcap")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "rule_1.pcap"), 0755); err != nil {
		t.Fatal(err)
	}
	result, err = eng.Run([]*rules.ParsedRule{parsed.Rules[0], parsed.Rules[2]})
	if err != nil || result.FailureCount != 2 || result.Results[1].Error != "flowbit condition not met" {
		t.Fatalf("unexpected state after failed capture: %+v, err: %v", result, err)
	}
}
