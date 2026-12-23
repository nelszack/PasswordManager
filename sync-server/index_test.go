package main

import (
	"fmt"
	"testing"
)

// Commits append to a chain in place, but never into a slot another state
// holds: advancing the same state twice (a commit that never published, then
// its retry) leaves the first result intact, and no state ever sees another
// state's records.
func TestAdvanceNeverChangesAnotherState(t *testing.T) {
	var key [32]byte
	delta := func(n int) snapshot { return snapshot{Version: fmt.Sprint(n), Size: 1, delta: true} }
	state := (*vaultState)(nil).advance(snapshot{Version: "anchor", Size: 100}, key)
	var states []*vaultState
	for n := 1; n <= 100; n++ {
		state = state.advance(delta(n), key)
		states = append(states, state)
	}
	shared := &states[len(states)-1].records[0]
	abandoned := state.advance(delta(1000), key)
	retried := state.advance(delta(2000), key)
	if abandoned.head().Version != "1000" || retried.head().Version != "2000" {
		t.Fatalf("a retry overwrote an abandoned commit's state: %q", abandoned.head().Version)
	}
	if &abandoned.records[0] != shared || &retried.records[0] == shared {
		t.Fatal("expected one append in place and one copy")
	}
	for i, s := range states {
		if len(s.records) != i+2 || s.head().Version != fmt.Sprint(i+1) {
			t.Fatalf("state %d changed: %d records, head %q", i, len(s.records), s.head().Version)
		}
	}
}
