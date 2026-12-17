package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"encoding/base64"
)

// fakeLog serves entries [0, size); answer may return an HTTP status to send instead.
// Entries listed in certs mention the certifier (and don't parse, so they must be reported).
func fakeLog(t *testing.T, size int64, certs []int64, answer func(start int64) int) *httptest.Server {
	t.Helper()
	match := map[int64]bool{}
	for _, c := range certs {
		match[c] = true
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		start, _ := strconv.ParseInt(q.URL.Query().Get("start"), 10, 64)
		end, _ := strconv.ParseInt(q.URL.Query().Get("end"), 10, 64)
		if code := answer(start); code != 0 {
			w.WriteHeader(code)
			return
		}
		// Short answers: never more than 100 entries.
		end = min(end, start+99, size-1)
		var out []string
		for i := start; i <= end; i++ {
			leaf := "x"
			if match[i] {
				leaf = string(needles[0]) + "refs/heads/main"
			}
			out = append(out, fmt.Sprintf(`{"leaf_input":%q,"extra_data":""}`, base64.StdEncoding.EncodeToString([]byte(leaf))))
		}
		fmt.Fprintf(w, `{"entries":[%s]}`, strings.Join(out, ","))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func testReader(url string, budget time.Duration) *reader {
	r := newReader(url, 1000, time.Now().Add(budget))
	r.backoff = 10 * time.Millisecond
	return r
}

func indexes(hits []hit) (out []int64) {
	for _, h := range hits {
		out = append(out, h.index)
	}
	return out
}

func TestReadsEveryEntryThroughRateLimits(t *testing.T) {
	var mu sync.Mutex
	n := 0
	srv := fakeLog(t, 3000, []int64{10, 99, 100, 255, 256, 2999}, func(int64) int {
		mu.Lock()
		defer mu.Unlock()
		if n++; n%5 == 0 {
			return 429
		}
		return 0
	})
	done, hits, _ := testReader(srv.URL, 20*time.Second).read(10, 3000)
	if want := []int64{10, 99, 100, 255, 256, 2999}; done != 3000 || !reflect.DeepEqual(indexes(hits), want) {
		t.Fatalf("done %d, hits %v", done, indexes(hits))
	}
}

func TestNeverMovesPastAnUnreadEntry(t *testing.T) {
	srv := fakeLog(t, 3000, []int64{5, 2000}, func(start int64) int {
		if start >= 1024 && start < 1280 {
			return 429
		}
		return 0
	})
	done, hits, err := testReader(srv.URL, 300*time.Millisecond).read(0, 3000)
	if done > 1024 || done%256 != 0 || err == nil {
		t.Fatalf("done %d, err %v", done, err)
	}
	// 2000 was found beyond the unread chunk: it is left for the next run, not recorded twice.
	if got := indexes(hits); len(got) > 1 {
		t.Fatalf("hits %v", got)
	}
}

func TestRateLimitedRunSavesNoProgress(t *testing.T) {
	srv := fakeLog(t, 3000, nil, func(int64) int { return 429 })
	s := &state{Next: 2000, Gaps: [][2]int64{{100, 900}}}
	_, whole, err := s.advance(testReader(srv.URL, 100*time.Millisecond), 3000)
	if err != nil || whole || s.Next != 2000 || !reflect.DeepEqual(s.Gaps, [][2]int64{{100, 900}}) {
		t.Fatalf("whole %v, state %+v, err %v", whole, s, err)
	}
}

func TestNewEntriesFirstThenGaps(t *testing.T) {
	srv := fakeLog(t, 3000, []int64{150, 1000, 2500}, func(start int64) int {
		if start >= 1536 && start < 1792 {
			return 500
		}
		return 0
	})
	path := filepath.Join(t.TempDir(), "scan.json")
	s := &state{Next: 2000, Gaps: [][2]int64{{100, 900}, {1000, 1900}}}
	hits, whole, err := s.advance(testReader(srv.URL, 500*time.Millisecond), 3000)
	if err != nil || !whole || s.Next != 3000 {
		t.Fatalf("whole %v, state %+v, err %v", whole, s, err)
	}
	if got := indexes(hits); !reflect.DeepEqual(got, []int64{2500, 150, 1000}) {
		t.Fatalf("hits %v", got)
	}
	if len(s.Gaps) != 1 || s.Gaps[0][1] != 1900 || s.Gaps[0][0] > 1536 {
		t.Fatalf("gaps %v", s.Gaps)
	}
	if err := s.write(path); err != nil {
		t.Fatal(err)
	}
	if back, err := readState(path); err != nil || !reflect.DeepEqual(back, s) {
		t.Fatalf("%+v, %v", back, err)
	}
}

func TestShrunkenLogIsAnError(t *testing.T) {
	s := &state{Next: 2000}
	if _, _, err := s.advance(testReader("http://127.0.0.1:1", time.Second), 1999); err == nil {
		t.Fatal("no error")
	}
}
