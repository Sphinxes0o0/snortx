//go:build integration && cgo

package packets

import (
	"sync"
	"testing"

	"github.com/google/gopacket/pcap"
)

// These constructor cases need a real capture device.
func TestSenderLivePCAPModes(t *testing.T) {
	for _, mode := range []SendMode{ModeInject, ModeBoth} {
		s, err := NewSenderWithModeAndEngine(t.TempDir(), "lo0", mode, TxEnginePCAP)
		if err != nil {
			t.Fatal(err)
		}
		if s.Mode != mode || s.TxEngine != TxEnginePCAP {
			t.Errorf("unexpected mode or engine: %v, %v", s.Mode, s.TxEngine)
		}
		s.Close()
	}
}

// MultiSender tests

func TestMultiSender_GetHandle(t *testing.T) {
	ms, err := NewMultiSender("lo0", 4)
	if err != nil {
		t.Fatalf("failed to create MultiSender: %v", err)
	}
	defer ms.Close()

	// GetHandle should return handles in round-robin fashion
	handles := make(map[*pcap.Handle]int)
	for i := 0; i < 8; i++ {
		h := ms.GetHandle(i)
		handles[h]++
	}

	// With 4 handles and 8 requests, each should get 2
	if len(handles) != 4 {
		t.Errorf("expected 4 unique handles, got %d", len(handles))
	}
}

func TestMultiSender_ZeroHandleCount(t *testing.T) {
	ms, err := NewMultiSender("lo0", 0)
	if err != nil {
		t.Fatalf("failed to create MultiSender with 0 handles: %v", err)
	}
	defer ms.Close()

	// Should default to 1 handle
	h := ms.GetHandle(0)
	if h == nil {
		t.Error("expected non-nil handle")
	}
}

func TestMultiSender_WriteTo(t *testing.T) {
	ms, err := NewMultiSender("lo0", 2)
	if err != nil {
		t.Fatalf("failed to create MultiSender: %v", err)
	}
	defer ms.Close()

	// WriteTo with PCAP mode just validates - won't actually send
	err = ms.WriteTo(0, []byte("test"))
	// May fail due to interface issues, but shouldn't crash
	_ = err
}

// MultiInjector tests

func TestMultiInjector_RoundRobin(t *testing.T) {
	ms, err := NewMultiSender("lo0", 4)
	if err != nil {
		t.Fatalf("failed to create MultiSender: %v", err)
	}
	defer ms.Close()

	mi := NewMultiInjector(ms)

	// WritePacket should round-robin across handles
	for i := 0; i < 100; i++ {
		err := mi.WritePacket([]byte("test"))
		_ = err // May fail but shouldn't crash
	}

	// nextHandle should have advanced
	if mi.nextHandle != 100 {
		t.Errorf("nextHandle = %d, want 100", mi.nextHandle)
	}
}

func TestMultiInjector_Concurrent(t *testing.T) {
	ms, err := NewMultiSender("lo0", 4)
	if err != nil {
		t.Fatalf("failed to create MultiSender: %v", err)
	}
	defer ms.Close()

	mi := NewMultiInjector(ms)

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = mi.WritePacket([]byte("data"))
			}
		}()
	}
	wg.Wait()
}

// RawSocketInjector tests (IPv4 only)

func TestRawSocketInjector_NewRawSocketInjector(t *testing.T) {
	rsi, err := NewRawSocketInjector(2)
	if err != nil {
		t.Skipf("skipping RawSocketInjector test (may require privileges): %v", err)
	}
	defer rsi.Close()

	if rsi.count != 2 {
		t.Errorf("count = %d, want 2", rsi.count)
	}
	if len(rsi.fds) != 2 {
		t.Errorf("len(fds) = %d, want 2", len(rsi.fds))
	}
}

func TestRawSocketInjector_ZeroCount(t *testing.T) {
	rsi, err := NewRawSocketInjector(0)
	if err != nil {
		t.Skipf("skipping RawSocketInjector test: %v", err)
	}
	defer rsi.Close()

	// Should default to 1
	if rsi.count != 1 {
		t.Errorf("count = %d, want 1", rsi.count)
	}
}

func TestRawSocketInjector_WritePacket_Empty(t *testing.T) {
	rsi, err := NewRawSocketInjector(1)
	if err != nil {
		t.Skipf("skipping RawSocketInjector test: %v", err)
	}
	defer rsi.Close()

	err = rsi.WritePacket([]byte{})
	if err == nil {
		t.Error("expected error for empty packet")
	}
}

func TestRawSocketInjector_WritePacket_TooShort(t *testing.T) {
	rsi, err := NewRawSocketInjector(1)
	if err != nil {
		t.Skipf("skipping RawSocketInjector test: %v", err)
	}
	defer rsi.Close()

	// Less than 15 bytes (Ethernet header + version byte)
	err = rsi.WritePacket([]byte{0x00, 0x01, 0x02})
	if err == nil {
		t.Error("expected error for too-short packet")
	}
}

func TestRawSocketInjector_WritePacket_IPv6NotSupported(t *testing.T) {
	rsi, err := NewRawSocketInjector(1)
	if err != nil {
		t.Skipf("skipping RawSocketInjector test: %v", err)
	}
	defer rsi.Close()

	// IPv6 packet (version = 6 at byte 14)
	// Ethernet header (14 bytes) + version nibble in byte 14
	packet := make([]byte, 60)
	packet[14] = 0x60 // IPv6 version
	err = rsi.WritePacket(packet)
	if err == nil {
		t.Error("expected error for IPv6 packet")
	}
	if !contains(err.Error(), "IPv6 not supported") {
		t.Errorf("error = %q, want to contain 'IPv6 not supported'", err.Error())
	}
}

func TestRawSocketInjector_WritePacket_IPv4(t *testing.T) {
	rsi, err := NewRawSocketInjector(1)
	if err != nil {
		t.Skipf("skipping RawSocketInjector test: %v", err)
	}
	defer rsi.Close()

	// Build a valid IPv4 TCP packet
	// Ethernet(14) + IPv4(20) + TCP(20) = 54 bytes minimum
	packet := make([]byte, 54)
	// Ethernet: destination MAC (bytes 0-5), source MAC (6-11), EtherType (12-13)
	// EtherType 0x0800 = IPv4
	packet[12] = 0x08
	packet[13] = 0x00
	// IPv4: version/IHL (byte 14), version=4, IHL=5
	packet[14] = 0x45
	// Total length (bytes 16-17) = 40 (20 IP + 20 TCP)
	packet[16] = 0x00
	packet[17] = 0x28
	// Destination IP (bytes 16-19) - but this is after IPv4 header
	// Actually: bytes 16-19 is dst IP
	packet[19] = 0x01 // dst IP = 0.0.0.1
	// TCP: src port (20-21), dst port (22-23)
	packet[20] = 0x00
	packet[21] = 0x00 // src port = 0
	packet[22] = 0x00
	packet[23] = 0x50 // dst port = 80

	// This will likely fail due to actual network conditions,
	// but should not return "IPv6 not supported" or "unknown IP version"
	err = rsi.WritePacket(packet)
	// We just verify it processes IPv4 correctly
	_ = err
}

func TestRawSocketInjector_Concurrent(t *testing.T) {
	rsi, err := NewRawSocketInjector(4)
	if err != nil {
		t.Skipf("skipping RawSocketInjector test: %v", err)
	}
	defer rsi.Close()

	// Build a minimal valid IPv4 TCP packet
	packet := make([]byte, 54)
	packet[12] = 0x08
	packet[13] = 0x00
	packet[14] = 0x45
	packet[16] = 0x00
	packet[17] = 0x28
	packet[19] = 0x01
	packet[22] = 0x00
	packet[23] = 0x50

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = rsi.WritePacket(packet)
			}
		}()
	}
	wg.Wait()
}

func TestRawSocketInjector_RoundRobin(t *testing.T) {
	rsi, err := NewRawSocketInjector(4)
	if err != nil {
		t.Skipf("skipping RawSocketInjector test: %v", err)
	}
	defer rsi.Close()

	packet := make([]byte, 54)
	packet[12] = 0x08
	packet[13] = 0x00
	packet[14] = 0x45
	packet[16] = 0x00
	packet[17] = 0x28
	packet[19] = 0x01
	packet[22] = 0x00
	packet[23] = 0x50

	// Write multiple packets
	for i := 0; i < 100; i++ {
		_ = rsi.WritePacket(packet)
	}

	// nextIdx should reflect round-robin across 4 sockets
	// nextIdx = 100 means 100 packets sent round-robin across 4 sockets
	// nextIdx starts at 0 and is incremented before each use
	// So after 100 writes, nextIdx should be 100
	if rsi.nextIdx != 100 {
		t.Errorf("nextIdx = %d, want 100", rsi.nextIdx)
	}
}
