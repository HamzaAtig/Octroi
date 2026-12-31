package snapshot

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSnapshot(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	stored, loads, down := 1, 0, false
	s := New(func(context.Context) (int, error) {
		loads++
		if down {
			return 0, errors.New("connection refused")
		}
		return stored, nil
	}, 5*time.Second, func() time.Time { return at }, "the value")
	get := func() int {
		t.Helper()
		v, err := s.Get(context.Background())
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		return v
	}

	// With no copy and no database there is nothing safe to serve.
	down = true
	if _, err := s.Get(context.Background()); err == nil {
		t.Fatal("a value was invented while nothing had been read")
	}
	down = false

	if get() != 1 || get() != 1 || loads != 2 {
		t.Fatalf("the copy was not reused inside the delay (%d reads, one of them refused)", loads)
	}
	// A change made elsewhere is seen after the delay at most.
	stored = 2
	at = at.Add(4 * time.Second)
	if get() != 1 {
		t.Fatal("the copy expired before its delay")
	}
	at = at.Add(time.Second)
	if get() != 2 {
		t.Fatal("the change was not seen after the delay")
	}
	// A change made here is seen at once.
	stored = 3
	s.Drop()
	if get() != 3 {
		t.Fatal("the change was not seen after the copy was dropped")
	}
	// The database stops answering: the last copy keeps being served, and the next read waits.
	down = true
	at = at.Add(time.Minute)
	before := loads
	if get() != 3 || get() != 3 {
		t.Fatal("the expired copy was not served during the outage")
	}
	if loads != before+1 || s.Failures() != 1 {
		t.Fatalf("%d reads and %d failures during the outage, want one of each", loads-before, s.Failures())
	}
	// The database is back: the value is fresh again after the delay.
	down, stored = false, 4
	at = at.Add(5 * time.Second)
	if get() != 4 {
		t.Fatal("the value did not come back fresh after the outage")
	}
}

func TestAZeroDelayReadsEveryTime(t *testing.T) {
	loads := 0
	s := New(func(context.Context) (int, error) { loads++; return loads, nil }, 0, nil, "the value")
	for want := 1; want <= 3; want++ {
		if v, _ := s.Get(context.Background()); v != want {
			t.Fatalf("read %d returned %d", want, v)
		}
	}
}
