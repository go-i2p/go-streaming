package streaming

import (
	"context"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	go_i2cp "github.com/go-i2p/go-i2cp"
)

// inBubble runs f with a connection that has no router, in virtual time.
// sent returns how many packets the connection has tried to send.
func inBubble(t *testing.T, f func(t *testing.T, conn *StreamConn, sent func() uint64)) {
	synctest.Test(t, func(t *testing.T) {
		manager, err := NewStreamManager(go_i2cp.NewClient(&go_i2cp.ClientCallBacks{}))
		if err != nil {
			t.Fatal(err)
		}
		defer manager.Close()
		peer, err := go_i2cp.NewDestination(go_i2cp.NewCrypto())
		if err != nil {
			t.Fatal(err)
		}
		conn, err := createConnectionStruct(manager.Session(), manager, peer, 10001, 80, DefaultMTU)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.abort()
		f(t, conn, func() uint64 { return manager.GetMessageStats().TotalSent })
	})
}

func data(seq uint32) *Packet {
	return &Packet{SequenceNum: seq, SendStreamID: 1, RecvStreamID: 7, Payload: []byte("x")}
}

func expectSent(t *testing.T, what string, sent func() uint64, want uint64) {
	t.Helper()
	synctest.Wait()
	if got := sent(); got != want {
		t.Errorf("%s: %d packets sent, want %d", what, got, want)
	}
}

func TestMissingPacketIsReportedAgain(t *testing.T) {
	inBubble(t, func(t *testing.T, conn *StreamConn, sent func() uint64) {
		conn.setState(StateEstablished)
		conn.recvSeq = 1
		conn.processPacket(data(2))
		expectSent(t, "at once", sent, 1)
		time.Sleep(550 * time.Millisecond)
		expectSent(t, "first round", sent, 1+nacksPerRound)
		time.Sleep(time.Hour)
		expectSent(t, "peer never answers", sent, 1+nacksPerRound*maxNackRounds)

		conn.processPacket(data(4))
		conn.processPacket(data(1))
		before := sent()
		conn.processPacket(data(3))
		time.Sleep(time.Hour)
		expectSent(t, "nothing missing", sent, before+1)
	})
}

func TestOvertakenPacketIsNotReportedAgain(t *testing.T) {
	inBubble(t, func(t *testing.T, conn *StreamConn, sent func() uint64) {
		conn.setState(StateEstablished)
		conn.recvSeq = 1
		conn.processPacket(data(2))
		time.Sleep(200 * time.Millisecond)
		conn.processPacket(data(1))
		time.Sleep(time.Hour)
		expectSent(t, "one ACK each", sent, 2)
	})
}

func TestPacketWaitingForTheReaderIsNotReported(t *testing.T) {
	inBubble(t, func(t *testing.T, conn *StreamConn, sent func() uint64) {
		conn.setState(StateEstablished)
		conn.recvSeq = 1
		conn.processPacket(data(2))
		conn.recvBuf.Write(make([]byte, conn.recvBuf.Size()))
		conn.processPacket(data(1))
		if len(conn.nackList) != 0 {
			t.Errorf("reports %v, but has it", conn.nackList)
		}
		before := sent()
		time.Sleep(time.Hour)
		expectSent(t, "nothing missing", sent, before)
	})
}

func TestClosedConnectionReportsNothing(t *testing.T) {
	inBubble(t, func(t *testing.T, conn *StreamConn, sent func() uint64) {
		conn.setState(StateEstablished)
		conn.recvSeq = 1
		conn.processPacket(data(2))
		conn.abort()
		conn.processPacket(data(3))
		before := sent()
		time.Sleep(time.Hour)
		expectSent(t, "after the end", sent, before)
	})
}

func TestLostSynAckIsReported(t *testing.T) {
	inBubble(t, func(t *testing.T, conn *StreamConn, sent func() uint64) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		for _, seq := range []uint32{1, 3, MaxWindowSize + 1} {
			conn.recvChan <- data(seq)
		}
		if _, err := conn.waitForSynAck(ctx); err == nil {
			t.Error("no SYN-ACK, but no error either")
		}
		expectSent(t, "one round", sent, nacksPerRound)

		pkt := conn.synAckNACK(7)
		if pkt.SendStreamID != 7 || pkt.AckThrough != 3 || !slices.Equal(pkt.NACKs, []uint32{0, 2}) {
			t.Errorf("wrong report: %+v", pkt)
		}
		if conn.remoteStreamID != 0 {
			t.Error("kept the stream ID of an unsigned packet")
		}
	})
}
