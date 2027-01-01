package streaming

import (
	"errors"
	"io"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	go_i2cp "github.com/go-i2p/go-i2cp"
)

// readFrom runs f with an established connection that has no router, in virtual
// time, while Read waits for data. result gets what Read returned.
func readFrom(t *testing.T, f func(t *testing.T, conn *StreamConn, result chan error)) {
	synctest.Test(t, func(t *testing.T) {
		peer, err := go_i2cp.NewDestination(go_i2cp.NewCrypto())
		if err != nil {
			t.Fatal(err)
		}
		conn, err := createConnectionStruct(&go_i2cp.Session{}, nil, peer, 10001, 80, DefaultMTU)
		if err != nil {
			t.Fatal(err)
		}
		conn.session = nil // counts packets as sent
		conn.setState(StateEstablished)
		conn.sendSeq, conn.recvSeq = 1, 1
		conn.srtt = time.Second
		conn.calculateRTO()
		startConnectionGoroutines(conn)
		defer conn.abort()

		result := make(chan error, 1)
		go func() {
			_, err := conn.Read(make([]byte, 10))
			result <- err
		}()
		f(t, conn, result)
	})
}

func TestReadFailsIfPeerIsGone(t *testing.T) {
	readFrom(t, func(t *testing.T, conn *StreamConn, result chan error) {
		start := time.Now()
		err := <-result
		if !errors.Is(err, syscall.ETIMEDOUT) || errors.Is(err, io.EOF) {
			t.Errorf("Read returned %v", err)
		}
		if d := time.Since(start); d < 5*time.Minute || d > 10*time.Minute {
			t.Errorf("gave up after %v", d)
		}
	})
}

func TestIdleConnectionLivesIfPeerAnswers(t *testing.T) {
	readFrom(t, func(t *testing.T, conn *StreamConn, result chan error) {
		asked := 0
		for start := time.Now(); time.Since(start) < 24*time.Hour; time.Sleep(4 * time.Minute) {
			conn.mu.Lock()
			seq, waiting := conn.sendSeq-1, len(conn.sentPackets) > 0
			conn.mu.Unlock()
			if waiting {
				asked++
				conn.processPacket(&Packet{SendStreamID: 1, RecvStreamID: 7, AckThrough: seq})
			}
		}
		if asked < 100 {
			t.Errorf("asked the peer only %d times", asked)
		}
		conn.processPacket(&Packet{SequenceNum: 1, SendStreamID: 1, RecvStreamID: 7, Payload: []byte("x")})
		if err := <-result; err != nil {
			t.Error(err)
		}
	})
}

func TestDataDoesNotWaitForKeepalive(t *testing.T) {
	for srtt, want := range map[time.Duration]time.Duration{0: initialRTO, time.Second: 2 * time.Second} {
		readFrom(t, func(t *testing.T, conn *StreamConn, _ chan error) {
			dataAfterKeepalive(t, conn, srtt, want)
		})
	}
}

func dataAfterKeepalive(t *testing.T, conn *StreamConn, srtt, want time.Duration) {
	time.Sleep(5 * time.Minute)
	conn.mu.Lock()
	defer conn.mu.Unlock()
	conn.srtt = srtt
	probe := conn.sentPackets[1]
	if probe == nil || probe.retryCount < 3 || conn.rto != MaxRTO {
		t.Fatalf("no unanswered packet: %+v, RTO %v", probe, conn.rto)
	}
	conn.sendDataChunk([]byte("x"))
	if time.Since(probe.sentTime) != 0 || conn.rto > want {
		t.Errorf("data waits for a packet sent %v ago, RTO %v", time.Since(probe.sentTime), conn.rto)
	}
	if conn.sentPackets[2] == nil {
		t.Error("data has no sequence number of its own")
	}
}
