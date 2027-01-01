package streaming

import (
	"bytes"
	"runtime"
	"testing"
	"testing/synctest"

	go_i2cp "github.com/go-i2p/go-i2cp"
)

// fillQueue hands n messages to the manager like go-i2cp does, all before the packet
// processor gets to run, and returns how many of them wait.
func fillQueue(sm *StreamManager, n int, message func() []byte) int {
	for range n {
		sm.handleIncomingMessage(nil, nil, 6, 0, 0, &go_i2cp.Stream{Buffer: bytes.NewBuffer(message())})
	}
	return len(sm.incomingPackets)
}

func TestWindowsOfManyStreamsAreKept(t *testing.T) {
	sm := newStreamManagerBase(nil) // its processor doesn't run
	n := 20 * MaxWindowSize         // each in a buffer as large as those of go-i2cp
	if got := fillQueue(sm, n, func() []byte { return make([]byte, 1730, 1<<16) }); got != n {
		t.Errorf("%d of %d packets kept", got, n)
	}
}

func TestIncomingQueueIsBounded(t *testing.T) {
	for _, tt := range []struct {
		name    string
		count   int
		message func() []byte
	}{
		{"packets", 2 * maxIncomingPackets, func() []byte { return make([]byte, 1730) }},
		{"empty", 2 * maxIncomingPackets, func() []byte { return nil }},
		{"small, unpacked", 2 * maxIncomingPackets, func() []byte { return make([]byte, 22, 1<<16) }},
		{"huge, unpacked", 20, func() []byte { return make([]byte, 5<<20) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sm := newStreamManagerBase(nil)
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			waiting := fillQueue(sm, tt.count, tt.message)
			runtime.GC()
			runtime.ReadMemStats(&after)
			if waiting == 0 || waiting > maxIncomingPackets {
				t.Errorf("%d packets wait", waiting)
			}
			if held := int64(after.HeapAlloc) - int64(before.HeapAlloc); held > 2*maxIncomingBytes {
				t.Errorf("%d MB held", held>>20)
			}
			runtime.KeepAlive(sm)
		})
	}
}

// After a flood, everything that was counted is given back.
func TestIncomingQueueTakesPacketsAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sm := newStreamManagerBase(nil)
		fillQueue(sm, 2*maxIncomingPackets, func() []byte { return make([]byte, 1730) })
		fillQueue(sm, 2*maxIncomingPackets, func() []byte { return nil })
		sm.processorWg.Add(1)
		go sm.processPackets()
		synctest.Wait()
		if n, held := len(sm.incomingPackets), sm.incomingBytes.Load(); n != 0 || held != 0 {
			t.Errorf("%d packets and %d bytes left", n, held)
		}
		sm.Close()
	})
}
