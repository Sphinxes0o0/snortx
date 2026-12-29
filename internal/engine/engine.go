package engine

import (
	"fmt"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/user/snortx/internal/packets"
	"github.com/user/snortx/internal/reports"
	"github.com/user/snortx/internal/rules"
)

const (
	// maxPCRECacheSize is the maximum number of PCRE patterns to cache
	maxPCRECacheSize = 1000
	// pcreCacheCleanupThreshold is when to trigger cleanup (number of entries)
	pcreCacheCleanupThreshold = 1200
)

type cachedRegex struct {
	regex      *regexp.Regexp
	lastAccess time.Time
}

// pcreCacheEntry is used for cache eviction sorting
type pcreCacheEntry struct {
	key  string
	time time.Time
}

type Engine struct {
	generator *packets.Generator
	sender    *packets.Sender

	WorkerCount int
	resultChan  chan *packets.SendResult

	mu sync.Mutex
	wg sync.WaitGroup

	testRunResult *reports.TestRunResult
	pcreCache     map[string]*cachedRegex

	// flowbitState tracks flowbit states for stateful rule processing
	flowbitState map[string]bool
}

type EngineConfig struct {
	Generator   *packets.Generator
	Sender      *packets.Sender
	WorkerCount int
	OutputDir   string
}

func New(cfg EngineConfig) (*Engine, error) {
	workerCount := cfg.WorkerCount
	if workerCount <= 0 {
		workerCount = runtime.NumCPU()
	}

	e := &Engine{
		generator:     cfg.Generator,
		sender:        cfg.Sender,
		WorkerCount:   workerCount,
		testRunResult: reports.NewTestRunResult(),
		pcreCache:     make(map[string]*cachedRegex),
	}

	e.testRunResult.TestRunID = fmt.Sprintf("run_%d", time.Now().Unix())

	return e, nil
}

func (e *Engine) Run(parsedRules []*rules.ParsedRule) (*reports.TestRunResult, error) {
	// Reset channels and result for each run
	e.resultChan = make(chan *packets.SendResult, e.WorkerCount*2)
	e.testRunResult = reports.NewTestRunResult()
	e.testRunResult.TestRunID = fmt.Sprintf("run_%d", time.Now().Unix())
	e.testRunResult.StartedAt = time.Now()

	e.flowbitState = make(map[string]bool)

	// Only one worker may observe or change flowbits. Route those rules to a
	// FIFO in file order, while independent rules share the remaining workers.
	// With one worker, the common FIFO already preserves the entire input order.
	workers := e.WorkerCount
	jobs := make(chan *rules.ParsedRule, workers*2)
	var ordered chan *rules.ParsedRule
	if workers > 1 && slices.ContainsFunc(parsedRules, hasFlowbits) {
		ordered = make(chan *rules.ParsedRule, workers*2)
		e.wg.Go(func() { e.worker(ordered) })
		workers--
	}
	for range workers {
		e.wg.Go(func() { e.worker(jobs) })
	}

	go func() {
		for _, rule := range parsedRules {
			if ordered != nil && hasFlowbits(rule) {
				ordered <- rule
			} else {
				jobs <- rule
			}
		}
		close(jobs)
		if ordered != nil {
			close(ordered)
		}
		e.wg.Wait()
		close(e.resultChan)
	}()

	for result := range e.resultChan {
		tr := &reports.TestResult{
			RuleSID:     result.RuleSID,
			RuleMsg:     result.RuleMsg,
			Protocol:    result.Protocol,
			PacketsGen:  result.PacketsGen,
			PacketsSent: result.PacketsSent,
			PCAPPath:    result.PCAPPath,
			Status:      result.Status,
			Error:       result.Error,
			Duration:    result.Duration,
		}
		e.mu.Lock()
		e.testRunResult.AddResult(tr)
		e.mu.Unlock()
	}

	e.testRunResult.CompletedAt = time.Now()

	return e.testRunResult, nil
}

func hasFlowbits(rule *rules.ParsedRule) bool {
	return len(rule.Flowbits) > 0
}

func (e *Engine) worker(jobs <-chan *rules.ParsedRule) {
	for rule := range jobs {
		e.processRule(rule)
	}
}

func (e *Engine) processRule(rule *rules.ParsedRule) {
	start := time.Now()

	if !e.checkFlowbits(rule) {
		e.resultChan <- &packets.SendResult{
			RuleSID:  rule.RuleID.SID,
			RuleMsg:  rule.Msg,
			Protocol: rule.Protocol,
			Status:   "failed",
			Error:    "flowbit condition not met",
		}
		return
	}

	// Generate packets
	pkts, err := e.generator.Generate(rule)
	if err != nil {
		e.resultChan <- &packets.SendResult{
			RuleSID:  rule.RuleID.SID,
			RuleMsg:  rule.Msg,
			Protocol: rule.Protocol,
			Status:   "failed",
			Error:    fmt.Sprintf("generation failed: %v", err),
		}
		return
	}

	// Validate PCRE if present
	if len(rule.PCREMatches) > 0 {
		payload := pkts[0].Data()
		if err := e.validatePCRE(rule.PCREMatches, payload); err != nil {
			e.resultChan <- &packets.SendResult{
				RuleSID:  rule.RuleID.SID,
				RuleMsg:  rule.Msg,
				Protocol: rule.Protocol,
				Status:   "failed",
				Error:    fmt.Sprintf("PCRE mismatch: %v", err),
			}
			return
		}
	}

	// Send and record
	result := e.sender.SendAndRecord(rule, pkts)
	result.RuleSID = rule.RuleID.SID
	result.RuleMsg = rule.Msg
	result.Protocol = rule.Protocol
	result.PacketsGen = len(pkts)
	result.Duration = time.Since(start)

	if result.Status == "success" && hasFlowbits(rule) {
		e.setFlowbits(rule)
	}

	e.resultChan <- &result
}

// checkFlowbits checks if flowbit conditions are met for a rule.
func (e *Engine) checkFlowbits(rule *rules.ParsedRule) bool {
	if len(rule.Flowbits) == 0 {
		return true
	}

	for _, fb := range rule.Flowbits {
		switch fb.Op {
		case rules.FlowbitIsSet:
			if !e.flowbitState[fb.Name] {
				return false
			}
		case rules.FlowbitNotSet:
			if e.flowbitState[fb.Name] {
				return false
			}
		}
	}
	return true
}

// setFlowbits sets flowbit states after a successful rule match
func (e *Engine) setFlowbits(rule *rules.ParsedRule) {
	for _, fb := range rule.Flowbits {
		switch fb.Op {
		case rules.FlowbitSet:
			e.flowbitState[fb.Name] = true
		case rules.FlowbitToggle:
			e.flowbitState[fb.Name] = !e.flowbitState[fb.Name]
		case rules.FlowbitUnset:
			e.flowbitState[fb.Name] = false
		}
	}
}

func (e *Engine) validatePCRE(pcreMatches []rules.PCREMatch, payload []byte) error {
	if len(payload) == 0 {
		return fmt.Errorf("empty payload")
	}

	for _, pcre := range pcreMatches {
		pattern := pcre.Pattern
		modifiers := pcre.Modifiers

		if strings.Contains(modifiers, "i") {
			pattern = "(?i)" + pattern
		}
		if strings.Contains(modifiers, "m") {
			pattern = "(?m)" + pattern
		}
		if strings.Contains(modifiers, "s") {
			pattern = "(?s)" + pattern
		}

		// Check cache first
		cacheKey := pattern
		e.mu.Lock()
		cached, found := e.pcreCache[cacheKey]
		if found {
			cached.lastAccess = time.Now()
			e.mu.Unlock()
			if !cached.regex.Match(payload) {
				return fmt.Errorf("payload does not match PCRE /%s/%s", pcre.Pattern, pcre.Modifiers)
			}
			continue
		}

		// Compile and cache
		re, err := regexp.Compile(pattern)
		if err != nil {
			e.mu.Unlock()
			return fmt.Errorf("invalid PCRE pattern: %v", err)
		}

		e.pcreCache[cacheKey] = &cachedRegex{
			regex:      re,
			lastAccess: time.Now(),
		}

		// Evict if cache is too large
		if len(e.pcreCache) >= pcreCacheCleanupThreshold {
			e.evictPCRECache()
		}
		e.mu.Unlock()

		if !re.Match(payload) {
			return fmt.Errorf("payload does not match PCRE /%s/%s", pcre.Pattern, pcre.Modifiers)
		}
	}

	return nil
}

// evictPCRECache removes oldest entries when cache exceeds maxPCRECacheSize
func (e *Engine) evictPCRECache() {
	// If cache is under limit, nothing to do
	if len(e.pcreCache) <= maxPCRECacheSize {
		return
	}

	// Find and remove oldest entries to get back to maxPCRECacheSize
	targetSize := maxPCRECacheSize / 2 // Remove half to avoid frequent eviction
	toRemove := len(e.pcreCache) - targetSize

	if toRemove <= 0 {
		return
	}

	// Find oldest entries
	var entries []pcreCacheEntry
	for k, v := range e.pcreCache {
		entries = append(entries, pcreCacheEntry{key: k, time: v.lastAccess})
	}

	// Sort by access time (oldest first)
	// Use a stable sort approach without holding the lock during sorting
	sortPCREEntries(entries)

	// Build list of keys to delete (outside lock scope)
	var keysToDelete []string
	for i := 0; i < toRemove && i < len(entries); i++ {
		keysToDelete = append(keysToDelete, entries[i].key)
	}

	// Delete entries (lock is not held during this phase)
	for _, key := range keysToDelete {
		delete(e.pcreCache, key)
	}
}

// sortPCREEntries sorts entries by access time (oldest first) using bubble sort
func sortPCREEntries(entries []pcreCacheEntry) {
	for i := 0; i < len(entries)-1; i++ {
		for j := i + 1; j < len(entries); j++ {
			if entries[j].time.Before(entries[i].time) {
				entries[i], entries[j] = entries[j], entries[i]
			}
		}
	}
}

func (e *Engine) Stop() {
	// Run closes the work queues after dispatching all rules,
	// so we only wait for workers to finish. This is safe to call
	// even after Run() completes.
	e.wg.Wait()
}
