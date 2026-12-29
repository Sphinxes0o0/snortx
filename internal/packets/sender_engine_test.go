package packets

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func TestParseTxEngine(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    TxEngine
		wantErr bool
	}{
		{name: "default empty", in: "", want: TxEnginePCAP},
		{name: "pcap", in: "pcap", want: TxEnginePCAP},
		{name: "sendmmsg", in: "sendmmsg", want: TxEngineSendMmsg},
		{name: "afpacket", in: "afpacket", want: TxEngineAFPacket},
		{name: "invalid", in: "foo", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseTxEngine(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseTxEngine() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.want {
				t.Fatalf("ParseTxEngine() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNewSenderWithModeAndEngine_UnimplementedEngine(t *testing.T) {
	// AF_PACKET is now implemented on Linux, but would fail at injector creation
	// On macOS, the actual injector creation (NewAFpacketInjector) would fail
	// Since AF_PACKET is Linux-only, we just verify the engine type is accepted
	// and sender creation succeeds (injector is created later by CLI)
	_, err := NewSenderWithModeAndEngine(t.TempDir(), "lo0", ModeInject, TxEngineAFPacket)
	if err != nil {
		t.Fatalf("unexpected error for AF_PACKET sender: %v", err)
	}
}

func TestNewSenderWithModeAndEngine_Combinations(t *testing.T) {
	tmpDir := t.TempDir()

	tests := []struct {
		name        string
		mode        SendMode
		engine      TxEngine
		wantErr     bool
		errContains string
	}{
		{
			name:    "PCAP mode with PCAP engine",
			mode:    ModePCAP,
			engine:  TxEnginePCAP,
			wantErr: false,
		},
		{
			name:    "PCAP mode with SendMmsg engine",
			mode:    ModePCAP,
			engine:  TxEngineSendMmsg,
			wantErr: false, // No injector needed for PCAP mode
		},
		{
			name:    "PCAP mode with AFpacket engine",
			mode:    ModePCAP,
			engine:  TxEngineAFPacket,
			wantErr: false, // No injector needed for PCAP mode
		},
		{
			name:    "Inject mode with SendMmsg engine",
			mode:    ModeInject,
			engine:  TxEngineSendMmsg,
			wantErr: false, // SendMmsg returns nil injector (created by CLI)
		},
		{
			name:    "Inject mode with AFpacket engine",
			mode:    ModeInject,
			engine:  TxEngineAFPacket,
			wantErr: false, // AFpacket returns nil injector (created by CLI)
		},
		{
			name:        "Invalid engine",
			mode:        ModePCAP,
			engine:      TxEngine("invalid"),
			wantErr:     true,
			errContains: "invalid tx engine",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := NewSenderWithModeAndEngine(tmpDir, "lo0", tt.mode, tt.engine)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tt.errContains)
				}
				if tt.errContains != "" && !contains(err.Error(), tt.errContains) {
					t.Fatalf("error %q does not contain %q", err.Error(), tt.errContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if s == nil {
				t.Fatal("expected non-nil sender")
			}
			if s.Mode != tt.mode {
				t.Errorf("Mode = %v, want %v", s.Mode, tt.mode)
			}
			if s.TxEngine != tt.engine {
				t.Errorf("TxEngine = %v, want %v", s.TxEngine, tt.engine)
			}
			s.Close()
		})
	}
}

func TestNewSender_InvalidOutputDir(t *testing.T) {
	// A file cannot be used as a parent directory, even by a privileged runner.
	parent := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(parent, nil, 0600); err != nil {
		t.Fatal(err)
	}
	_, err := NewSender(filepath.Join(parent, "output"), "")
	if err == nil {
		t.Fatal("expected error for invalid output dir")
	}
}

func TestSender_MkdirAll(t *testing.T) {
	tmpDir := t.TempDir()
	nestedDir := filepath.Join(tmpDir, "a", "b", "c")

	s, err := NewSender(nestedDir, "lo0")
	if err != nil {
		t.Fatalf("failed to create sender with nested dir: %v", err)
	}
	defer s.Close()

	// Verify directory was created
	if _, err := os.Stat(nestedDir); os.IsNotExist(err) {
		t.Errorf("directory %s was not created", nestedDir)
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsHelper(s, substr))
}

func containsHelper(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// A local sink keeps the queue tests independent of device access and cgo.
type countingSink struct{ writes atomic.Int64 }

func (c *countingSink) WritePacketData([]byte) error {
	c.writes.Add(1)
	return nil
}

func (c *countingSink) Close() {}

func testSender() (*Sender, *countingSink) {
	sink := new(countingSink)
	return &Sender{Mode: ModeBoth, TxEngine: TxEnginePCAP, injector: sink}, sink
}

func TestBurstSender_QueueFull(t *testing.T) {
	s, _ := testSender()

	// Create BurstSender with tiny queue to force full case
	bs := NewBurstSender(s, 1)
	defer bs.Close()

	// First write should succeed (queue has space)
	err := bs.WritePacket([]byte("first"))
	if err != nil {
		t.Errorf("first WritePacket failed: %v", err)
	}

	// Second write might go to queue or direct send depending on timing
	// Due to select with default, if channel is full, it sends directly
	err = bs.WritePacket([]byte("second"))
	if err != nil {
		t.Errorf("second WritePacket failed: %v", err)
	}
}

func TestBurstSender_ZeroQueueSize(t *testing.T) {
	s, err := NewSenderWithMode(t.TempDir(), "lo0", ModePCAP)
	if err != nil {
		t.Fatalf("failed to create sender: %v", err)
	}
	defer s.Close()

	// Zero queue size should default to 4096
	bs := NewBurstSender(s, 0)
	defer bs.Close()

	// Should work fine
	err = bs.WritePacket([]byte("test"))
	if err != nil {
		t.Errorf("WritePacket failed: %v", err)
	}
}

func TestBurstSender_CloseDrainsQueue(t *testing.T) {
	s, sink := testSender()

	bs := NewBurstSender(s, 100)

	// Write some packets
	for i := 0; i < 10; i++ {
		if err := bs.WritePacket([]byte("packet")); err != nil {
			t.Errorf("WritePacket: %v", err)
		}
	}

	// Close should drain remaining packets
	bs.Close()

	if got := sink.writes.Load(); got != 10 {
		t.Fatalf("got %d writes after close, want 10", got)
	}
}

func TestBurstSender_ConcurrentWrites(t *testing.T) {
	s, sink := testSender()

	bs := NewBurstSender(s, 100)

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_ = bs.WritePacket([]byte("data"))
			}
		}()
	}
	wg.Wait()
	bs.Close()
	if got := sink.writes.Load(); got != 1000 {
		t.Fatalf("got %d writes after close, want 1000", got)
	}
}

// Sender.InjectPacket tests

func TestSender_InjectPacket_EmptyData(t *testing.T) {
	s, _ := testSender()
	err := s.InjectPacket([]byte{})
	if err == nil {
		t.Error("expected error for empty packet")
	}
	if !contains(err.Error(), "empty") {
		t.Errorf("error = %q, want to contain 'empty'", err.Error())
	}
}

func TestSender_InjectPacket_WrongMode(t *testing.T) {
	s, err := NewSenderWithMode(t.TempDir(), "lo0", ModePCAP)
	if err != nil {
		t.Fatalf("failed to create sender: %v", err)
	}
	defer s.Close()

	err = s.InjectPacket([]byte("data"))
	if err == nil {
		t.Error("expected error for PCAP-only mode")
	}
	if !contains(err.Error(), "does not support injection") {
		t.Errorf("error = %q, want to contain 'does not support injection'", err.Error())
	}
}

func TestSender_InjectPacket_NoInjector(t *testing.T) {
	// Create sender with ModeInject but TxEngineSendMmsg which has nil injector
	s, err := NewSenderWithModeAndEngine(t.TempDir(), "lo0", ModeInject, TxEngineSendMmsg)
	if err != nil {
		t.Fatalf("failed to create sender: %v", err)
	}
	defer s.Close()

	// This sender has nil injector even in inject mode
	err = s.InjectPacket([]byte("data"))
	if err == nil {
		t.Error("expected error when injector is nil")
	}
	if !contains(err.Error(), "pcap handle is not initialized") {
		t.Errorf("error = %q, want to contain 'pcap handle is not initialized'", err.Error())
	}
}

// SendMode and TxEngine constants

func TestSendMode_Values(t *testing.T) {
	if ModePCAP != 0 {
		t.Errorf("ModePCAP = %d, want 0", ModePCAP)
	}
	if ModeInject != 1 {
		t.Errorf("ModeInject = %d, want 1", ModeInject)
	}
	if ModeBoth != 2 {
		t.Errorf("ModeBoth = %d, want 2", ModeBoth)
	}
}

func TestTxEngine_Values(t *testing.T) {
	if TxEnginePCAP != "pcap" {
		t.Errorf("TxEnginePCAP = %q, want 'pcap'", TxEnginePCAP)
	}
	if TxEngineSendMmsg != "sendmmsg" {
		t.Errorf("TxEngineSendMmsg = %q, want 'sendmmsg'", TxEngineSendMmsg)
	}
	if TxEngineAFPacket != "afpacket" {
		t.Errorf("TxEngineAFPacket = %q, want 'afpacket'", TxEngineAFPacket)
	}
}
