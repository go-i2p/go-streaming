package streaming

import (
	"bytes"
	"testing"
	"time"

	go_i2cp "github.com/go-i2p/go-i2cp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dialDelayed dials a new peer with a connect delay. It needs no router, see
// newOfflineConn.
func dialDelayed(t *testing.T, delay time.Duration) (*StreamManager, *StreamConn) {
	t.Helper()
	manager, _ := newOfflineConn(t)
	manager.SetConnectDelay(delay)
	peer, err := go_i2cp.NewDestination(go_i2cp.NewCrypto())
	require.NoError(t, err)
	conn, err := DialWithManager(manager, peer, 10002, 80)
	require.NoError(t, err)
	t.Cleanup(conn.abort)
	return manager, conn
}

// sentSYN waits until conn has sent its SYN and returns it.
func sentSYN(t *testing.T, conn *StreamConn) *Packet {
	t.Helper()
	var data []byte
	require.Eventually(t, func() bool {
		conn.mu.Lock()
		defer conn.mu.Unlock()
		data = conn.handshakeData
		return data != nil
	}, 5*time.Second, time.Millisecond)
	syn := &Packet{}
	require.NoError(t, syn.Unmarshal(data))
	return syn
}

// answerSYN delivers the peer's SYN-ACK.
func answerSYN(t *testing.T, manager *StreamManager, conn *StreamConn, ackThrough uint32, payload []byte) {
	t.Helper()
	pkt := &Packet{
		SendStreamID: conn.localStreamID, RecvStreamID: 9, AckThrough: ackThrough, Payload: payload,
		Flags:         FlagSYN | FlagMaxPacketSizeIncluded | FlagSignatureIncluded | FlagFromIncluded,
		MaxPacketSize: DefaultMTU, FromDestination: conn.dest,
	}
	key, err := conn.dest.SigningKeyPair()
	require.NoError(t, err)
	require.NoError(t, SignPacket(pkt, key))
	deliver(t, manager, conn, 80, pkt)
}

// TestConnectDelay_SYNCarriesFirstData verifies that the first data goes out
// with the SYN and that data in the SYN-ACK reaches a waiting reader.
func TestConnectDelay_SYNCarriesFirstData(t *testing.T) {
	manager, conn := dialDelayed(t, time.Minute)

	n, err := conn.Write([]byte("request"))
	require.NoError(t, err)
	assert.Equal(t, 7, n)
	syn := sentSYN(t, conn)
	assert.NotZero(t, syn.Flags&FlagSYN)
	assert.Equal(t, "request", string(syn.Payload))

	read := make(chan string, 1)
	go func() {
		buf := make([]byte, 100)
		n, _ := conn.Read(buf)
		read <- string(buf[:n])
	}()
	answerSYN(t, manager, conn, 0, []byte("response"))
	select {
	case got := <-read:
		assert.Equal(t, "response", got)
	case <-time.After(5 * time.Second):
		t.Fatal("reader did not get the data of the SYN-ACK")
	}
}

// TestConnectDelay_WithoutData verifies that the SYN is sent after the delay if
// nothing was written.
func TestConnectDelay_WithoutData(t *testing.T) {
	_, conn := dialDelayed(t, 20*time.Millisecond)
	assert.Empty(t, sentSYN(t, conn).Payload)
}

// TestConnectDelay_MoreDataWaits verifies that data which does not fit into the
// SYN is sent once the peer has answered.
func TestConnectDelay_MoreDataWaits(t *testing.T) {
	manager, conn := dialDelayed(t, time.Minute)
	data := bytes.Repeat([]byte("x"), DefaultMTU+100)

	written := make(chan int, 1)
	go func() {
		n, _ := conn.Write(data)
		written <- n
	}()
	assert.Len(t, sentSYN(t, conn).Payload, DefaultMTU)
	select {
	case <-written:
		t.Fatal("the rest was sent before the handshake was done")
	case <-time.After(50 * time.Millisecond):
	}

	answerSYN(t, manager, conn, 0, nil)
	select {
	case n := <-written:
		assert.Equal(t, len(data), n)
	case <-time.After(5 * time.Second):
		t.Fatal("the rest was not sent")
	}
	conn.mu.Lock()
	defer conn.mu.Unlock()
	require.Contains(t, conn.sentPackets, uint32(1))
	assert.Len(t, conn.sentPackets, 1)
}

// TestConnectDelay_FailureIsReported verifies that Read and Write return the
// error that Dial could not.
func TestConnectDelay_FailureIsReported(t *testing.T) {
	manager, conn := dialDelayed(t, time.Minute)
	_, err := conn.Write([]byte("request"))
	require.NoError(t, err)
	sentSYN(t, conn)

	answerSYN(t, manager, conn, 5, nil) // acknowledges a packet we never sent
	_, err = conn.Read(make([]byte, 1))
	assert.ErrorContains(t, err, "invalid SYN-ACK")
	_, err = conn.Write([]byte("more"))
	assert.ErrorContains(t, err, "invalid SYN-ACK")
	_, known := manager.connections.Load(conn.localStreamID)
	assert.False(t, known)
}

// TestConnectDelay_Close verifies that closing drops an unused connection, and
// otherwise sends the CLOSE after the handshake.
func TestConnectDelay_Close(t *testing.T) {
	manager, unused := dialDelayed(t, time.Minute)
	require.NoError(t, unused.Close())
	_, known := manager.connections.Load(unused.localStreamID)
	assert.False(t, known)

	manager, conn := dialDelayed(t, time.Minute)
	_, err := conn.Write([]byte("request"))
	require.NoError(t, err)
	sentSYN(t, conn)
	require.NoError(t, conn.Close())
	_, known = manager.connections.Load(conn.localStreamID)
	assert.True(t, known)

	answerSYN(t, manager, conn, 0, nil)
	require.Eventually(t, func() bool {
		conn.mu.Lock()
		defer conn.mu.Unlock()
		return !conn.closePending && conn.state != StateSynSent && conn.state != StateEstablished
	}, 5*time.Second, time.Millisecond, "the CLOSE was not sent")
}
