package streaming

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"

	go_i2cp "github.com/go-i2p/go-i2cp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newOfflineConn returns a connection to a new peer that is registered with a
// manager. It needs no router: packets the connection sends go nowhere.
func newOfflineConn(t *testing.T) (*StreamManager, *StreamConn) {
	t.Helper()
	manager, err := NewStreamManager(go_i2cp.NewClient(&go_i2cp.ClientCallBacks{}))
	require.NoError(t, err)
	t.Cleanup(func() { manager.Close() })

	peer, err := go_i2cp.NewDestination(go_i2cp.NewCrypto())
	require.NoError(t, err)
	conn, err := createConnectionStruct(manager.Session(), manager, peer, 10001, 80, DefaultMTU)
	require.NoError(t, err)
	manager.RegisterConnection(conn.localPort, conn.remotePort, peer, conn)
	return manager, conn
}

// deliver hands a packet to the manager as if it came from the network.
func deliver(t *testing.T, manager *StreamManager, conn *StreamConn, srcPort uint16, pkt *Packet) {
	t.Helper()
	data, err := pkt.Marshal()
	require.NoError(t, err)
	manager.dispatchPacket(&incomingPacket{
		srcDest: conn.dest, srcPort: srcPort, destPort: conn.localPort, payload: data,
	})
}

// TestRoutingByOwnStreamID verifies that packets are matched by the stream ID
// we chose, which peers send in SendStreamID.
func TestRoutingByOwnStreamID(t *testing.T) {
	manager, conn := newOfflineConn(t)
	conn.localStreamID, conn.remoteStreamID = 7, 9
	manager.connections.Clear()
	manager.RegisterConnection(conn.localPort, conn.remotePort, conn.dest, conn)

	deliver(t, manager, conn, 80, &Packet{SendStreamID: 7, RecvStreamID: 9, SequenceNum: 1})
	assert.Len(t, conn.recvChan, 1, "packet for our stream ID")

	deliver(t, manager, conn, 0, &Packet{SendStreamID: 7, RecvStreamID: 9, SequenceNum: 2})
	assert.Len(t, conn.recvChan, 2, "peers may answer from another port")

	deliver(t, manager, conn, 80, &Packet{SendStreamID: 9, RecvStreamID: 7, SequenceNum: 3})
	deliver(t, manager, conn, 80, &Packet{SendStreamID: 7, RecvStreamID: 8, SequenceNum: 3})
	assert.Len(t, conn.recvChan, 2, "packets with other stream IDs")

	deliver(t, manager, conn, 80, &Packet{SendStreamID: 7, Flags: FlagRESET})
	assert.Len(t, conn.recvChan, 3, "RESET from a peer that lost the connection")
}

// TestSentStreamIDs verifies that packets carry the peer's stream ID in
// SendStreamID and ours in RecvStreamID.
func TestSentStreamIDs(t *testing.T) {
	manager, conn := newOfflineConn(t)
	conn.localStreamID, conn.remoteStreamID = 7, 9

	synAck := conn.buildSynAckPacket()
	assert.Equal(t, uint32(9), synAck.SendStreamID)
	assert.Equal(t, uint32(7), synAck.RecvStreamID)

	reset := manager.createResetPacket(9)
	assert.Equal(t, uint32(9), reset.SendStreamID)
	assert.Equal(t, uint32(0), reset.RecvStreamID)
}

// TestInitialSequenceNumber verifies that the SYN and SYN-ACK are packet 0.
func TestInitialSequenceNumber(t *testing.T) {
	manager, conn := newOfflineConn(t)
	assert.Zero(t, conn.buildSYNPacket(nil).SequenceNum)

	listener := &StreamListener{manager: manager, session: manager.Session(), localPort: 80, localMTU: DefaultMTU}
	incoming, err := listener.createIncomingConnection(conn.buildSYNPacket(nil), 10001, conn.dest)
	require.NoError(t, err)
	synAck := incoming.buildSynAckPacket()
	assert.Zero(t, synAck.SequenceNum)
	assert.Zero(t, synAck.AckThrough)
	assert.Equal(t, conn.localStreamID, synAck.SendStreamID)
}

// TestReplayPreventionHash verifies that a SYN names the peer by the hash of
// its destination as sent on the wire.
func TestReplayPreventionHash(t *testing.T) {
	_, conn := newOfflineConn(t)

	wire := go_i2cp.NewStream(nil)
	require.NoError(t, conn.dest.WriteToMessage(wire))
	want := sha256.Sum256(wire.Bytes())

	nacks, err := conn.generateReplayPreventionNACKs()
	require.NoError(t, err)
	got := make([]byte, 0, len(want))
	for _, nack := range nacks {
		got = binary.BigEndian.AppendUint32(got, nack)
	}
	assert.Equal(t, want[:], got)
}
