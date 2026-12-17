package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	ct "github.com/google/certificate-transparency-go"
)

// state is the saved scan position: every entry below Next has been read, except those in
// Gaps ([start, end) ranges, oldest first).
type state struct {
	Next int64      `json:"next"`
	Gaps [][2]int64 `json:"gaps"`
}

func readState(path string) (*state, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s state
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if s.Next <= 0 {
		return nil, fmt.Errorf("%s: no scan position", path)
	}
	for _, g := range s.Gaps {
		if g[0] < 0 || g[1] <= g[0] || g[1] > s.Next {
			return nil, fmt.Errorf("%s: bad gap %v", path, g)
		}
	}
	return &s, nil
}

func (s *state) write(path string) error {
	if s.Gaps == nil {
		s.Gaps = [][2]int64{}
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}

func (s *state) unread() (n int64) {
	for _, g := range s.Gaps {
		n += g[1] - g[0]
	}
	return n
}

// advance reads the new entries [Next, to), then as much of the gaps as time allows. It
// reports whether every new entry was read; unfinished gaps are left for the next run.
func (s *state) advance(r *reader, to int64) ([]hit, bool, error) {
	if to < s.Next {
		return nil, false, fmt.Errorf("tree size %d is below the scan position %d", to, s.Next)
	}
	from := s.Next
	done, hits, err := r.read(from, to)
	report("new entries", from, done, to, err)
	s.Next = done
	if done < to {
		return hits, false, nil
	}
	var left [][2]int64
	for _, g := range s.Gaps {
		if !time.Now().Before(r.deadline) {
			left = append(left, g)
			continue
		}
		done, h, err := r.read(g[0], g[1])
		report("gap", g[0], done, g[1], err)
		hits = append(hits, h...)
		if done < g[1] {
			left = append(left, [2]int64{done, g[1]})
		}
	}
	s.Gaps = left
	if n := s.unread(); n > 0 {
		fmt.Printf("idcheck: %d older entries still to read\n", n)
	}
	return hits, true, nil
}

func report(what string, from, done, to int64, err error) {
	fmt.Printf("idcheck: %s: read %d of %d (%d to %d)\n", what, done-from, to-from, from, done)
	if done < to && err != nil {
		fmt.Printf("idcheck: %s: stopped: %v\n", what, err)
	}
}

// reader reads the log at a bounded rate until its deadline. The log answers HTTP 429 when
// it wants less traffic: every worker then pauses, and the rate is halved and recovers slowly.
type reader struct {
	base     string
	client   *http.Client
	deadline time.Time
	maxRate  float64
	backoff  time.Duration // pause after a failed request

	mu   sync.Mutex
	rate float64
	next time.Time // when the next request may start
}

func newReader(base string, rps float64, deadline time.Time) *reader {
	return &reader{
		base:     strings.TrimRight(base, "/"),
		client:   &http.Client{Timeout: 60 * time.Second},
		deadline: deadline,
		maxRate:  rps,
		rate:     rps,
		backoff:  5 * time.Second,
	}
}

// wait blocks until this request may start; false means the deadline comes first.
func (r *reader) wait() bool {
	r.mu.Lock()
	at := r.next
	if now := time.Now(); at.Before(now) {
		at = now
	}
	if !at.Before(r.deadline) {
		r.mu.Unlock()
		return false
	}
	r.next = at.Add(time.Duration(float64(time.Second) / r.rate))
	r.mu.Unlock()
	time.Sleep(time.Until(at))
	return true
}

func (r *reader) succeeded() {
	r.mu.Lock()
	r.rate = min(r.maxRate, r.rate+0.02)
	r.mu.Unlock()
}

func (r *reader) failed(pause time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Requests already in flight fail together: slow down once for all of them.
	if until := time.Now().Add(pause); until.After(r.next.Add(pause / 2)) {
		r.rate = max(0.2, r.rate/2)
		r.next = until
	}
}

// The log serves at most 256 entries per request, aligned to multiples of 256.
const chunk = 256

// read reads [from, to) and returns how far it got without leaving anything out, with the
// entries below that point that mention a certifier workflow. It stops early only at the
// deadline; err is then the last request error, if there was one.
func (r *reader) read(from, to int64) (int64, []hit, error) {
	const workers = 8
	type result struct {
		start, end int64
		ok         bool
		hits       []hit
		err        error
	}
	jobs, results := make(chan [2]int64), make(chan result)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				hits, ok, err := r.readChunk(j[0], j[1])
				results <- result{j[0], j[1], ok, hits, err}
			}
		}()
	}
	go func() {
		for i := from; i < to && time.Now().Before(r.deadline); {
			end := min((i/chunk+1)*chunk, to)
			jobs <- [2]int64{i, end}
			i = end
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()
	var all []result
	var lastErr error
	for res := range results {
		all = append(all, res)
		if res.err != nil {
			lastErr = res.err
		}
	}
	// Keep only what is contiguous from the start: anything after an unread chunk is read again.
	sort.Slice(all, func(i, j int) bool { return all[i].start < all[j].start })
	done := from
	var hits []hit
	for _, res := range all {
		if !res.ok || res.start != done {
			break
		}
		done = res.end
		hits = append(hits, res.hits...)
	}
	return done, hits, lastErr
}

// readChunk reads every entry in [from, to), retrying until the deadline.
func (r *reader) readChunk(from, to int64) (hits []hit, ok bool, lastErr error) {
	for i := from; i < to; {
		if !r.wait() {
			return nil, false, lastErr
		}
		entries, pause, err := r.getEntries(i, to-1)
		if err != nil {
			lastErr = err
			r.failed(max(pause, r.backoff))
			continue
		}
		r.succeeded()
		for k := range entries {
			e := &entries[k]
			if !hasNeedle(e.LeafInput, e.ExtraData) {
				continue
			}
			idx := i + int64(k)
			h, err := parseLeaf(idx, e)
			if err != nil {
				// A matching entry we can't parse is reported, never skipped.
				h = hit{index: idx}
				fmt.Fprintf(os.Stderr, "idcheck: entry %d mentions the certifier but did not parse: %v\n", idx, err)
			}
			hits = append(hits, h)
		}
		i += int64(len(entries))
	}
	return hits, true, nil
}

// getEntries makes one request. The log may return fewer entries than asked for.
func (r *reader) getEntries(start, end int64) ([]ct.LeafEntry, time.Duration, error) {
	resp, err := r.client.Get(fmt.Sprintf("%s/ct/v1/get-entries?start=%d&end=%d", r.base, start, end))
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		secs, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		return nil, time.Duration(secs) * time.Second, fmt.Errorf("get-entries %d-%d: HTTP %d", start, end, resp.StatusCode)
	}
	var body ct.GetEntriesResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, 0, err
	}
	if n := int64(len(body.Entries)); n == 0 || n > end-start+1 {
		return nil, 0, fmt.Errorf("get-entries %d-%d: %d entries", start, end, n)
	}
	return body.Entries, 0, nil
}
