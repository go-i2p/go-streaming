package streaming

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/go-i2p/crypto/dsa"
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

// receive returns the packet as the peer of conn would see it arrive.
func receive(t *testing.T, manager *StreamManager, conn *StreamConn, pkt *Packet) (*Packet, error) {
	t.Helper()
	data, err := pkt.Marshal()
	require.NoError(t, err)
	return manager.unmarshalIncomingPacket(&incomingPacket{payload: data})
}

// TestPeerSignatureWithoutFrom verifies that a signed packet without a FROM
// destination is checked against the peer of the connection.
func TestPeerSignatureWithoutFrom(t *testing.T) {
	manager, conn := newOfflineConn(t)
	peerKey, err := conn.dest.SigningKeyPair()
	require.NoError(t, err)
	ourKey, err := manager.Session().SigningKeyPair()
	require.NoError(t, err)

	closePkt := &Packet{SendStreamID: conn.localStreamID, SequenceNum: 1, Flags: FlagCLOSE | FlagSignatureIncluded, FromDestination: conn.dest}
	require.NoError(t, SignPacket(closePkt, peerKey))
	got, err := receive(t, manager, conn, closePkt)
	require.NoError(t, err)
	assert.NoError(t, conn.verifyPeerSignatureLocked(got, "CLOSE"))

	require.NoError(t, SignPacket(closePkt, ourKey))
	got, err = receive(t, manager, conn, closePkt)
	require.NoError(t, err)
	assert.Error(t, conn.verifyPeerSignatureLocked(got, "CLOSE"), "signed by someone else")
}

// TestPeerSignatureWithOfflineKey verifies packets signed with a transient key,
// both with the offline signature and, later in the connection, without it.
func TestPeerSignatureWithOfflineKey(t *testing.T) {
	manager, conn := newOfflineConn(t)
	public, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	peerKey, err := conn.dest.SigningKeyPair()
	require.NoError(t, err)
	offsig := &OfflineSig{Expires: uint32(time.Now().Add(time.Hour).Unix()), TransientSigType: SignatureTypeEd25519, TransientPublicKey: public}
	offsig.DestSignature, err = peerKey.Sign(buildOfflineSignatureData(offsig))
	require.NoError(t, err)

	sign := func(pkt *Packet) {
		pkt.FromDestination = conn.dest
		pkt.Signature = make([]byte, ed25519.SignatureSize)
		data, err := pkt.Marshal()
		require.NoError(t, err)
		pkt.Signature = ed25519.Sign(private, data)
	}

	synAck := &Packet{
		SendStreamID: conn.localStreamID, RecvStreamID: 9, OfflineSignature: offsig,
		Flags: FlagSYN | FlagFromIncluded | FlagSignatureIncluded | FlagOfflineSignature,
	}
	sign(synAck)
	got, err := receive(t, manager, conn, synAck)
	require.NoError(t, err)
	require.NoError(t, conn.verifyPeerSignatureLocked(got, "SYN-ACK"))
	conn.peerOfflineSig = got.OfflineSignature

	closePkt := &Packet{SendStreamID: conn.localStreamID, RecvStreamID: 9, SequenceNum: 1, Flags: FlagCLOSE | FlagSignatureIncluded}
	sign(closePkt)
	got, err = receive(t, manager, conn, closePkt)
	require.NoError(t, err)
	assert.NoError(t, conn.verifyPeerSignatureLocked(got, "CLOSE"))

	offsig.DestSignature[0] ^= 1
	sign(synAck)
	got, err = receive(t, manager, conn, synAck)
	require.NoError(t, err)
	assert.Error(t, conn.verifyPeerSignatureLocked(got, "SYN-ACK"), "transient key not signed by the peer")
}

// TestRepeatedSYN verifies that a SYN the peer sends again, because our SYN-ACK
// was lost, does not open a second connection.
func TestRepeatedSYN(t *testing.T) {
	manager, client := newOfflineConn(t)
	listener := &StreamListener{manager: manager, session: manager.Session(), localPort: 80, localMTU: DefaultMTU, acceptChan: make(chan *StreamConn, 2)}

	syn := client.buildSYNPacket(nil)
	syn.FromDestination = client.dest
	key, err := client.dest.SigningKeyPair()
	require.NoError(t, err)
	require.NoError(t, SignPacket(syn, key))

	conn, err := listener.createIncomingConnection(syn, client.localPort, client.dest)
	require.NoError(t, err)
	assert.Nil(t, listener.findConnection(syn, client.dest))
	manager.RegisterConnection(80, client.localPort, client.dest, conn)
	manager.inbound.Store(conn.remoteStreamID, conn)
	assert.Same(t, conn, listener.findConnection(syn, client.dest))

	_ = listener.handleIncomingSYN(syn, client.localPort, client.dest)
	assert.Empty(t, listener.acceptChan)

	manager.unregisterConnection(conn)
	assert.Nil(t, listener.findConnection(syn, client.dest))
}

// TestDataAroundHandshake verifies that data sent with the SYN-ACK, data that
// overtakes it, and data that a CLOSE overtakes all reach the reader.
func TestDataAroundHandshake(t *testing.T) {
	_, conn := newOfflineConn(t)
	peerKey, err := conn.dest.SigningKeyPair()
	require.NoError(t, err)
	conn.sendSeq = 1 // the SYN was sent
	conn.setState(StateSynSent)

	conn.earlyPackets = []*Packet{{RecvStreamID: 9, SequenceNum: 2, Payload: []byte("c")}}
	require.NoError(t, conn.processSynAck(&Packet{RecvStreamID: 9, Flags: FlagSYN, Payload: []byte("a")}))
	conn.finishHandshake()
	require.NoError(t, conn.processPacket(&Packet{RecvStreamID: 9, SequenceNum: 1, Payload: []byte("b")}))

	closePkt := &Packet{RecvStreamID: 9, SequenceNum: 4, Flags: FlagCLOSE | FlagSignatureIncluded, FromDestination: conn.dest, Payload: []byte("e")}
	require.NoError(t, SignPacket(closePkt, peerKey))
	require.NoError(t, conn.processPacket(closePkt))
	assert.False(t, conn.closed, "data before the CLOSE is still missing")
	require.NoError(t, conn.processPacket(&Packet{RecvStreamID: 9, SequenceNum: 3, Payload: []byte("d")}))
	assert.True(t, conn.closed)

	got, err := io.ReadAll(conn)
	require.NoError(t, err)
	assert.Equal(t, "abcde", string(got))
}

// TestDataWithSYN verifies that a listener takes data sent with the SYN, and
// data packets sent before the peer knows our stream ID.
func TestDataWithSYN(t *testing.T) {
	manager, client := newOfflineConn(t)
	listener := &StreamListener{manager: manager, session: manager.Session(), localPort: 80, localMTU: DefaultMTU}
	syn := client.buildSYNPacket(nil)
	syn.Payload = []byte("a")
	conn, err := listener.createIncomingConnection(syn, client.localPort, client.dest)
	require.NoError(t, err)
	manager.RegisterConnection(80, client.localPort, client.dest, conn)
	manager.inbound.Store(conn.remoteStreamID, conn)
	conn.setState(StateSynRcvd)

	deliver(t, manager, client, 80, &Packet{RecvStreamID: client.localStreamID, SequenceNum: 1, Flags: FlagNoACK, Payload: []byte("b")})
	require.Len(t, conn.recvChan, 1)
	require.NoError(t, conn.processPacket(<-conn.recvChan))
	assert.Equal(t, StateSynRcvd, conn.state, "the peer has not seen our SYN-ACK yet")
	require.NoError(t, conn.processPacket(&Packet{SendStreamID: conn.localStreamID, RecvStreamID: client.localStreamID, SequenceNum: 2, Payload: []byte("c")}))
	assert.Equal(t, StateEstablished, conn.state)

	buf := make([]byte, 8)
	n, err := conn.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "abc", string(buf[:n]))
}

// TestAckNewestPacket verifies that an ACK covers the newest packet received
// and names the missing ones, instead of stopping before the first gap.
func TestAckNewestPacket(t *testing.T) {
	_, conn := newOfflineConn(t)
	conn.recvSeq = 1
	for _, seq := range []uint32{1, 3, 5} {
		require.NoError(t, conn.handleDataLocked(&Packet{SequenceNum: seq, Payload: []byte("x")}))
	}
	assert.Equal(t, uint32(5), conn.highestReceivedLocked())
	assert.ElementsMatch(t, []uint32{2, 4}, conn.getNACKListSliceLocked(MaxNACKs))

	require.NoError(t, conn.handleDataLocked(&Packet{SequenceNum: 2, Payload: []byte("x")}))
	require.NoError(t, conn.handleDataLocked(&Packet{SequenceNum: 4, Payload: []byte("x")}))
	assert.Equal(t, uint32(5), conn.highestReceivedLocked())
	assert.Empty(t, conn.nackList)
}

// TestKeepMissingPackets verifies that a packet the peer reports as missing is
// kept until the peer has it, even though AckThrough is past it.
func TestKeepMissingPackets(t *testing.T) {
	_, conn := newOfflineConn(t)
	for seq := uint32(1); seq <= 3; seq++ {
		conn.sentPackets[seq] = &sentPacket{}
	}
	require.NoError(t, conn.handleAckLocked(&Packet{AckThrough: 3, NACKs: []uint32{2}}))
	assert.Len(t, conn.sentPackets, 1)
	assert.Contains(t, conn.sentPackets, uint32(2))

	require.NoError(t, conn.handleAckLocked(&Packet{AckThrough: 3}))
	assert.Empty(t, conn.sentPackets)
}

// TestECDSAPeerSignature verifies packets from destinations with ECDSA keys.
func TestECDSAPeerSignature(t *testing.T) {
	tests := []struct {
		name    string
		sigType int
		curve   elliptic.Curve
		sum     func([]byte) []byte
	}{
		{"P-256", SignatureTypeECDSA_SHA256_P256, elliptic.P256(), func(b []byte) []byte { h := sha256.Sum256(b); return h[:] }},
		{"P-384", SignatureTypeECDSA_SHA384_P384, elliptic.P384(), func(b []byte) []byte { h := sha512.Sum384(b); return h[:] }},
		{"P-521", SignatureTypeECDSA_SHA512_P521, elliptic.P521(), func(b []byte) []byte { h := sha512.Sum512(b); return h[:] }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tt.curve, rand.Reader)
			require.NoError(t, err)
			public, err := key.PublicKey.Bytes()
			require.NoError(t, err)
			public = public[1:]

			// Encryption key, padding, signing key, KEY certificate.
			inline := min(len(public), 128)
			wire := make([]byte, 384-inline)
			wire = append(wire, public[:inline]...)
			wire = append(wire, 5, 0, byte(4+len(public)-inline), 0, byte(tt.sigType), 0, 0)
			wire = append(wire, public[inline:]...)

			manager, conn := newOfflineConn(t)
			conn.dest, err = go_i2cp.NewDestinationFromMessage(go_i2cp.NewStream(wire), go_i2cp.NewCrypto())
			require.NoError(t, err)

			pkt := &Packet{SendStreamID: conn.localStreamID, SequenceNum: 1, Flags: FlagCLOSE | FlagFromIncluded | FlagSignatureIncluded, FromDestination: conn.dest}
			size := len(public)
			pkt.Signature = make([]byte, size)
			data, err := pkt.Marshal()
			require.NoError(t, err)
			r, s, err := ecdsa.Sign(rand.Reader, key, tt.sum(data))
			require.NoError(t, err)
			r.FillBytes(pkt.Signature[:size/2])
			s.FillBytes(pkt.Signature[size/2:])

			got, err := receive(t, manager, conn, pkt)
			require.NoError(t, err)
			assert.NoError(t, conn.verifyPeerSignatureLocked(got, "CLOSE"))

			got.raw[8] ^= 1
			assert.Error(t, conn.verifyPeerSignatureLocked(got, "CLOSE"))
		})
	}
}

// TestHandshakeRTT verifies that the handshake gives the first RTT sample, but
// not if its packet was sent twice.
func TestHandshakeRTT(t *testing.T) {
	for _, resent := range []bool{false, true} {
		_, conn := newOfflineConn(t)
		conn.sendSeq = 1
		conn.rto = 9 * time.Second
		conn.handshakeData, conn.handshakeSent = []byte{0}, time.Now().Add(-time.Second)
		if resent {
			_ = conn.resendHandshake()
		}
		require.NoError(t, conn.processSynAck(&Packet{RecvStreamID: 9, Flags: FlagSYN}))
		if resent {
			assert.Equal(t, 9*time.Second, conn.rto)
		} else {
			assert.InDelta(t, 3*time.Second, conn.rto, float64(100*time.Millisecond))
		}
	}
}

// TestCloseWaitsForAcks verifies that a closed connection stays until the peer
// has everything we sent, and is gone after that.
func TestCloseWaitsForAcks(t *testing.T) {
	manager, conn := newOfflineConn(t)
	conn.setState(StateClosing)
	conn.trackPacketForRetransmission(&Packet{SequenceNum: 1, Payload: []byte("x")}, nil)
	conn.trackPacketForRetransmission(&Packet{SequenceNum: 2, Flags: FlagCLOSE}, nil)
	conn.lingerLocked()

	_, err := conn.Write([]byte("y"))
	assert.Error(t, err)
	_, err = conn.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)

	require.NoError(t, conn.processPacket(&Packet{AckThrough: 2, NACKs: []uint32{1}}))
	_, known := manager.connections.Load(conn.localStreamID)
	assert.True(t, known, "the peer is still missing a packet")

	require.NoError(t, conn.processPacket(&Packet{AckThrough: 2}))
	_, known = manager.connections.Load(conn.localStreamID)
	assert.False(t, known)
	assert.Error(t, conn.ctx.Err())
}

// TestResetAfterClose verifies that the peer of a closed connection is told to stop
// sending, although its packets don't say who sent them.
func TestResetAfterClose(t *testing.T) {
	manager, conn := newOfflineConn(t)
	conn.setState(StateClosing)
	conn.remoteStreamID = 9
	conn.trackPacketForRetransmission(&Packet{SequenceNum: 2, Flags: FlagCLOSE}, nil)
	conn.lingerLocked()
	require.NoError(t, conn.processPacket(&Packet{AckThrough: 2}))

	v, ok := manager.unfinished.Load(conn.localStreamID)
	require.True(t, ok)
	closed := v.(*unfinishedConn)
	assert.Equal(t, conn.dest, closed.dest)

	send := func(remoteStreamID, seq uint32) time.Time {
		manager.routeToConnection(&Packet{SendStreamID: conn.localStreamID, RecvStreamID: remoteStreamID, SequenceNum: seq}, &incomingPacket{destPort: conn.localPort})
		return closed.resetAt
	}
	assert.Zero(t, send(9, 0), "a plain ACK needs no answer")
	assert.Zero(t, send(8, 3), "not from the peer")
	first := send(9, 3)
	assert.NotZero(t, first)
	assert.Equal(t, first, send(9, 4), "one RESET is enough for packets that arrive together")
	closed.resetAt = first.Add(-resetInterval)
	assert.True(t, send(9, 3).After(first), "the RESET may be lost")
}

// TestResendOncePerRTT verifies that many ACKs with the same missing packet
// make us send it, and reduce the window, only once per round trip.
func TestResendOncePerRTT(t *testing.T) {
	_, conn := newOfflineConn(t)
	conn.session = nil
	conn.srtt = time.Minute
	conn.cwnd = 64
	conn.sentPackets[5] = &sentPacket{sentTime: time.Now()}
	for range 10 {
		conn.handleNACKsLocked([]uint32{5})
	}
	assert.Equal(t, 1, conn.sentPackets[5].retryCount)
	assert.Equal(t, uint32(32), conn.cwnd)

	conn.sentPackets[5].sentTime = time.Now().Add(-2 * time.Minute)
	for range 2 {
		conn.handleNACKsLocked([]uint32{5})
	}
	assert.Equal(t, 2, conn.sentPackets[5].retryCount, "lost again")
}

// TestNothingOvertakesSynAck verifies that an accepted connection sends only its
// SYN-ACK until the peer has acknowledged it. i2pd gives up on a connection if
// it receives other packets first.
func TestNothingOvertakesSynAck(t *testing.T) {
	manager, conn := newOfflineConn(t)
	conn.setState(StateSynRcvd)
	assert.False(t, conn.windowFullLocked(), "the first data goes into the SYN-ACK")

	conn.sendSeq = 1
	require.NoError(t, conn.SetWriteDeadline(time.Now().Add(20*time.Millisecond)))
	n, err := conn.Write([]byte("x"))
	assert.Zero(t, n)
	assert.ErrorContains(t, err, "timeout")

	require.NoError(t, conn.Close())
	assert.Equal(t, StateSynRcvd, conn.state, "the CLOSE has to wait too")
	_, known := manager.connections.Load(conn.localStreamID)
	assert.True(t, known)

	require.NoError(t, conn.processPacket(&Packet{SendStreamID: conn.localStreamID}))
	assert.NotEqual(t, StateSynRcvd, conn.state)
	assert.False(t, conn.closePending)
}

// TestTimeoutResendsOldest verifies that a timeout does not resend the whole
// window at once.
func TestTimeoutResendsOldest(t *testing.T) {
	_, conn := newOfflineConn(t)
	conn.session = nil
	conn.rto = time.Second
	for seq := uint32(10); seq < 74; seq++ {
		conn.sentPackets[seq] = &sentPacket{sentTime: time.Now().Add(-time.Minute)}
	}
	require.NoError(t, conn.checkRetransmissions())
	for seq, info := range conn.sentPackets {
		assert.Equal(t, seq < 10+maxTimeoutResends, info.retryCount == 1, "packet %d", seq)
	}
}

// TestDSAPeerSignature verifies packets from destinations with DSA keys.
func TestDSAPeerSignature(t *testing.T) {
	key, err := dsa.DSAPrivateKey{}.Generate()
	require.NoError(t, err)
	public, err := key.Public()
	require.NoError(t, err)
	signer, err := key.NewSigner()
	require.NoError(t, err)

	data := []byte("packet")
	signature, err := signer.Sign(data)
	require.NoError(t, err)
	assert.True(t, verifySignature(SignatureTypeDSA_SHA1, public.Bytes(), data, signature))
	assert.False(t, verifySignature(SignatureTypeDSA_SHA1, public.Bytes(), []byte("other"), signature))
	assert.False(t, verifySignature(SignatureTypeDSA_SHA1, public.Bytes(), data, signature[:39]))
	assert.False(t, verifySignature(SignatureTypeDSA_SHA1, make([]byte, 128), data, signature))
}

// TestDSAOfflineSignature verifies that a destination with a DSA key can vouch
// for a transient key.
func TestDSAOfflineSignature(t *testing.T) {
	key, err := dsa.DSAPrivateKey{}.Generate()
	require.NoError(t, err)
	public, err := key.Public()
	require.NoError(t, err)
	signer, err := key.NewSigner()
	require.NoError(t, err)

	// Encryption key, signing key, NULL certificate.
	wire := append(make([]byte, 256), public.Bytes()...)
	wire = append(wire, 0, 0, 0)
	crypto := go_i2cp.NewCrypto()
	dest, err := go_i2cp.NewDestinationFromMessage(go_i2cp.NewStream(wire), crypto)
	require.NoError(t, err)

	transient, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	offsig := &OfflineSig{Expires: uint32(time.Now().Add(time.Hour).Unix()), TransientSigType: SignatureTypeEd25519, TransientPublicKey: transient}
	offsig.DestSignature, err = signer.Sign(buildOfflineSignatureData(offsig))
	require.NoError(t, err)
	assert.NoError(t, VerifyOfflineSignature(offsig, dest, crypto))

	offsig.Expires++
	assert.Error(t, VerifyOfflineSignature(offsig, dest, crypto))
}
