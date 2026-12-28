package streaming

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestListenerFor verifies that a listener on port 0 gets the connections to
// every port without its own listener.
func TestListenerFor(t *testing.T) {
	sm := &StreamManager{}
	assert.Nil(t, sm.listenerFor(80))

	web := &StreamListener{localPort: 80}
	sm.RegisterListener(80, web)
	assert.Same(t, web, sm.listenerFor(80))
	assert.Nil(t, sm.listenerFor(443))

	every := &StreamListener{localPort: 0}
	sm.RegisterListener(0, every)
	assert.Same(t, web, sm.listenerFor(80))
	assert.Same(t, every, sm.listenerFor(443))
	assert.Same(t, every, sm.listenerFor(0))
}

// TestIncomingConnectionPort verifies that a connection to a listener on port 0
// answers from the port that the peer dialed.
func TestIncomingConnectionPort(t *testing.T) {
	for _, listenPort := range []uint16{0, 80} {
		listener := &StreamListener{localPort: listenPort, localMTU: DefaultMTU}
		conn, err := listener.createIncomingConnection(&Packet{RecvStreamID: 7, destPort: 80}, 1234, nil)
		require.NoError(t, err)
		conn.cancel()
		assert.Equal(t, uint16(80), conn.localPort)
		assert.Equal(t, uint16(1234), conn.remotePort)
	}
}
