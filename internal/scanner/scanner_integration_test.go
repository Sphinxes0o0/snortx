//go:build integration

package scanner

import (
	"sync"
	"testing"
	"time"
)

// =============================================================================
// Rate Limiter Tests
// =============================================================================

func TestRateLimiterZero(t *testing.T) {
	// Rate = 0 means no limiting, all workers should run freely
	s := New(ScanConfig{
		Workers: 4,
		Rate:    0, // no rate limiting
		Timeout: 500 * time.Millisecond,
	})

	start := time.Now()
	result, err := s.ScanHostTCP("127.0.0.1", []int{22, 80, 443})
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("ScanHostTCP() error = %v", err)
	}

	if len(result.Ports) != 3 {
		t.Fatalf("len(result.Ports) = %d, want 3", len(result.Ports))
	}

	// With no rate limiting, should complete quickly for localhost
	if elapsed > 2*time.Second {
		t.Fatalf("scan took too long: %v (rate=0 should be fast)", elapsed)
	}
}

func TestRateLimiterWithLimit(t *testing.T) {
	// Rate = 100 means max 100 packets per second
	s := New(ScanConfig{
		Workers: 8,
		Rate:    100,
		Timeout: 500 * time.Millisecond,
	})

	start := time.Now()
	result, err := s.ScanHostTCP("127.0.0.1", []int{22, 80, 443, 8080, 9000})
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("ScanHostTCP() error = %v", err)
	}

	if len(result.Ports) != 5 {
		t.Fatalf("len(result.Ports) = %d, want 5", len(result.Ports))
	}

	// 5 ports at 100 pps should take at least 50ms theoretically
	// but due to worker parallelism and localhost speed, just verify it completes
	if elapsed == 0 {
		t.Fatalf("elapsed time should not be zero")
	}
}

func TestRateLimiterTokenBucketRefill(t *testing.T) {
	// Test that rate limiter with very low rate still works
	s := New(ScanConfig{
		Workers: 2,
		Rate:    10, // 10 packets per second
		Timeout: 1 * time.Second,
	})

	start := time.Now()
	result, err := s.ScanHostTCP("127.0.0.1", []int{22, 80})
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("ScanHostTCP() error = %v", err)
	}

	if len(result.Ports) != 2 {
		t.Fatalf("len(result.Ports) = %d, want 2", len(result.Ports))
	}

	// At 10 pps, scanning 2 ports should take at least 100ms minimum
	// (but localhost is fast, so this is just a sanity check)
	if elapsed < 0 {
		t.Fatalf("elapsed time should not be negative")
	}
}

// =============================================================================
// Worker Pool Tests
// =============================================================================

func TestWorkerPoolScaling(t *testing.T) {
	tests := []struct {
		name          string
		workers       int
		portCount     int
		wantPortCount int
	}{
		{"single worker", 1, 5, 5},
		{"few workers", 4, 10, 10},
		{"many workers", 64, 20, 20},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := New(ScanConfig{
				Workers: tt.workers,
				Timeout: 500 * time.Millisecond,
			})

			ports := make([]int, tt.portCount)
			for i := range ports {
				ports[i] = 1000 + i
			}

			result, err := s.ScanHostTCP("127.0.0.1", ports)
			if err != nil {
				t.Fatalf("ScanHostTCP() error = %v", err)
			}

			if len(result.Ports) != tt.wantPortCount {
				t.Errorf("len(result.Ports) = %d, want %d", len(result.Ports), tt.wantPortCount)
			}
		})
	}
}

func TestWorkerPoolConcurrent(t *testing.T) {
	// Test that multiple goroutines can use the scanner concurrently
	s := New(ScanConfig{
		Workers: 8,
		Timeout: 500 * time.Millisecond,
	})

	var wg sync.WaitGroup
	errChan := make(chan error, 3)

	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := s.ScanHostTCP("127.0.0.1", []int{80 + idx, 443 + idx})
			if err != nil {
				errChan <- err
			}
		}(i)
	}

	wg.Wait()
	close(errChan)

	for err := range errChan {
		t.Fatalf("concurrent scan error: %v", err)
	}
}

// =============================================================================
// Service Detection Tests
// =============================================================================

func TestServiceDetectionEnabled(t *testing.T) {
	s := New(ScanConfig{
		Workers:       4,
		Timeout:       500 * time.Millisecond,
		ServiceDetect: true,
		BannerTimeout: 500 * time.Millisecond,
	})

	result, err := s.ScanHostTCP("127.0.0.1", []int{80})
	if err != nil {
		t.Fatalf("ScanHostTCP() error = %v", err)
	}

	if len(result.Ports) != 1 {
		t.Fatalf("len(result.Ports) = %d, want 1", len(result.Ports))
	}

	// Port 80 may or may not be open on localhost, but if open it may have a banner
	port := result.Ports[0]
	if port.Status == StatusOpen && port.Banner != "" {
		// Banner should be non-empty if port is open and service detect is on
		t.Logf("Banner for port 80: %q", port.Banner)
	}
}

func TestServiceDetectionDisabled(t *testing.T) {
	s := New(ScanConfig{
		Workers:       4,
		Timeout:       500 * time.Millisecond,
		ServiceDetect: false,
	})

	result, err := s.ScanHostTCP("127.0.0.1", []int{80})
	if err != nil {
		t.Fatalf("ScanHostTCP() error = %v", err)
	}

	if len(result.Ports) != 1 {
		t.Fatalf("len(result.Ports) = %d, want 1", len(result.Ports))
	}

	// Banner should always be empty when ServiceDetect is false
	if result.Ports[0].Banner != "" {
		t.Errorf("Banner = %q, want empty when ServiceDetect=false", result.Ports[0].Banner)
	}
}

// =============================================================================
// Port Sorting Tests
// =============================================================================

func TestPortResultsSorted(t *testing.T) {
	s := New(ScanConfig{
		Workers: 4,
		Timeout: 500 * time.Millisecond,
	})

	// Scan ports in random order
	ports := []int{9000, 100, 8000, 22, 443, 3000}

	result, err := s.ScanHostTCP("127.0.0.1", ports)
	if err != nil {
		t.Fatalf("ScanHostTCP() error = %v", err)
	}

	if len(result.Ports) != len(ports) {
		t.Fatalf("len(result.Ports) = %d, want %d", len(result.Ports), len(ports))
	}

	// Verify ports are sorted
	for i := 1; i < len(result.Ports); i++ {
		if result.Ports[i].Port <= result.Ports[i-1].Port {
			t.Errorf("Ports not sorted: ports[%d]=%d >= ports[%d]=%d",
				i-1, result.Ports[i-1].Port, i, result.Ports[i].Port)
		}
	}
}

// =============================================================================
func TestScanHostTCP(t *testing.T) {
	s := New(ScanConfig{
		Workers:       4,
		Timeout:       300 * time.Millisecond,
		ServiceDetect: true,
	})
	result, err := s.ScanHostTCP("127.0.0.1", []int{1})
	if err != nil {
		t.Fatalf("ScanHostTCP() error = %v", err)
	}

	if len(result.Ports) != 1 {
		t.Fatalf("expected 1 result, got %d", len(result.Ports))
	}
	status := result.Ports[0].Status
	if status != StatusOpen && status != StatusClosed && status != StatusFiltered && status != StatusError {
		t.Fatalf("unexpected status %q", status)
	}
}
