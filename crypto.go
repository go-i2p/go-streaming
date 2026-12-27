package streaming

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"math/big"
	"time"

	"github.com/go-i2p/crypto/dsa"
	go_i2cp "github.com/go-i2p/go-i2cp"
)

// SignPacket signs a packet with the given Ed25519 signing key pair.
// The signature covers the entire marshaled packet with the signature field zeroed.
//
// Requirements:
//   - packet.FromDestination must be set (required for signature length calculation)
//   - packet.Flags must have FlagSignatureIncluded set
//   - keyPair must match the destination's public key
//
// Process:
//  1. Marshal the packet (signature field will be zeros or reserved space)
//  2. Zero out the signature bytes in the marshaled data
//  3. Sign the modified data
//  4. Update packet.Signature with the signature
//
// Returns error if marshalling fails or signing fails.
func SignPacket(pkt *Packet, keyPair *go_i2cp.Ed25519KeyPair) error {
	if err := validateSignPacketPrereqs(pkt); err != nil {
		return err
	}

	data, sigLen, err := prepareDataForSigning(pkt)
	if err != nil {
		return err
	}

	signature, err := signAndValidate(keyPair, data, sigLen)
	if err != nil {
		return err
	}

	pkt.Signature = signature
	return nil
}

// validateSignPacketPrereqs checks that the packet meets signing requirements.
func validateSignPacketPrereqs(pkt *Packet) error {
	if pkt.FromDestination == nil {
		return fmt.Errorf("cannot sign packet: FromDestination is nil")
	}
	if pkt.Flags&FlagSignatureIncluded == 0 {
		return fmt.Errorf("cannot sign packet: FlagSignatureIncluded not set")
	}
	return nil
}

// prepareDataForSigning marshals the packet and zeros the signature field.
// Returns the prepared data and the expected signature length.
func prepareDataForSigning(pkt *Packet) ([]byte, int, error) {
	data, err := pkt.Marshal()
	if err != nil {
		return nil, 0, fmt.Errorf("marshal for signing: %w", err)
	}

	sigOffset := findSignatureOffset(pkt)
	sigLen := getSignatureLength(pkt.FromDestination)
	if sigOffset+sigLen > len(data) {
		return nil, 0, fmt.Errorf("signature offset+length (%d) exceeds data length (%d)", sigOffset+sigLen, len(data))
	}

	for i := 0; i < sigLen; i++ {
		data[sigOffset+i] = 0
	}

	return data, sigLen, nil
}

// signAndValidate signs the data and validates the signature length.
func signAndValidate(keyPair *go_i2cp.Ed25519KeyPair, data []byte, expectedLen int) ([]byte, error) {
	signature, err := keyPair.Sign(data)
	if err != nil {
		return nil, fmt.Errorf("sign packet: %w", err)
	}

	if len(signature) != expectedLen {
		return nil, fmt.Errorf("signature length mismatch: expected %d, got %d", expectedLen, len(signature))
	}

	return signature, nil
}

// VerifyPacketSignature verifies a packet's signature using the public key
// from the packet's FromDestination field.
//
// Requirements:
//   - packet.FromDestination must be set
//   - packet.Signature must be set
//   - packet.Flags must have FlagSignatureIncluded set
//
// Process:
//  1. Take the packet as received, or marshal it, with the signature field zeroed
//  2. If the packet has an offline signature, verify it with the key from
//     FromDestination and use the transient key it vouches for from here on
//  3. Verify signature against the packet data
//
// Returns error if verification fails or prerequisites are not met.
func VerifyPacketSignature(pkt *Packet, crypto *go_i2cp.Crypto) error {
	if err := validateSignaturePrerequisites(pkt); err != nil {
		return err
	}

	if pkt.Flags&FlagOfflineSignature != 0 {
		if crypto == nil {
			crypto = go_i2cp.NewCrypto()
		}
		if err := VerifyOfflineSignature(pkt.OfflineSignature, pkt.FromDestination, crypto); err != nil {
			return err
		}
		return verifyTransientSignature(pkt, pkt.OfflineSignature)
	}

	data, err := signedData(pkt)
	if err != nil {
		return err
	}
	if !verifyDestinationSignature(pkt.FromDestination, data, pkt.Signature) {
		return fmt.Errorf("signature verification failed: invalid signature")
	}
	return nil
}

// verifyDestinationSignature verifies a signature with the signing key of a
// destination. Our own keys are always Ed25519, but older destinations that
// are still in use have ECDSA or DSA keys.
func verifyDestinationSignature(dest *go_i2cp.Destination, data, signature []byte) bool {
	sigType := getSignatureTypeFromDestination(dest)
	if sigType == SignatureTypeEd25519 {
		return dest.VerifySignature(data, signature)
	}

	wire, keyLen := serializeDestination(dest), getPublicKeyLength(uint16(sigType))
	if wire == nil {
		return false
	}
	// The signing key is at the end of the 128 bytes after the encryption key.
	// What doesn't fit there follows the two key types in the certificate.
	const keyEnd, excessStart = 384, 391
	key := bytes.Clone(wire[keyEnd-min(keyLen, 128) : keyEnd])
	if excess := keyLen - len(key); excess > 0 {
		if len(wire) < excessStart+excess {
			return false
		}
		key = append(key, wire[excessStart:excessStart+excess]...)
	}
	return verifySignature(sigType, key, data, signature)
}

// verifySignature verifies a signature with a public key as sent on the wire.
func verifySignature(sigType int, key, data, signature []byte) bool {
	var curve elliptic.Curve
	var digest []byte
	switch sigType {
	case SignatureTypeEd25519:
		return len(key) == ed25519.PublicKeySize && ed25519.Verify(key, data, signature)
	case SignatureTypeDSA_SHA1:
		public, err := dsa.NewDSAPublicKey(key)
		return err == nil && public.Verify(data, signature) == nil
	case SignatureTypeECDSA_SHA256_P256:
		sum := sha256.Sum256(data)
		curve, digest = elliptic.P256(), sum[:]
	case SignatureTypeECDSA_SHA384_P384:
		sum := sha512.Sum384(data)
		curve, digest = elliptic.P384(), sum[:]
	case SignatureTypeECDSA_SHA512_P521:
		sum := sha512.Sum512(data)
		curve, digest = elliptic.P521(), sum[:]
	default:
		log.WithField("sigType", sigType).Warn("unsupported signature type")
		return false
	}

	public, err := ecdsa.ParseUncompressedPublicKey(curve, append([]byte{4}, key...))
	if err != nil {
		return false
	}
	half := len(signature) / 2
	r, s := new(big.Int).SetBytes(signature[:half]), new(big.Int).SetBytes(signature[half:])
	return ecdsa.Verify(public, digest, r, s)
}

// verifyTransientSignature verifies a packet's signature with a transient key.
// The caller must have verified the offline signature the key came with.
func verifyTransientSignature(pkt *Packet, offsig *OfflineSig) error {
	data, err := signedData(pkt)
	if err != nil {
		return err
	}
	if !verifySignature(int(offsig.TransientSigType), offsig.TransientPublicKey, data, pkt.Signature) {
		return fmt.Errorf("signature verification failed: invalid transient signature")
	}
	return nil
}

// signedData returns the bytes a packet's signature covers.
func signedData(pkt *Packet) ([]byte, error) {
	if pkt.raw == nil {
		return marshalWithZeroedSignature(pkt)
	}
	data := bytes.Clone(pkt.raw)
	clear(data[pkt.sigOffset : pkt.sigOffset+len(pkt.Signature)])
	return data, nil
}

// validateSignaturePrerequisites checks that signature verification can proceed.
func validateSignaturePrerequisites(pkt *Packet) error {
	if pkt.FromDestination == nil {
		return fmt.Errorf("cannot verify: no FROM destination")
	}
	if len(pkt.Signature) == 0 {
		return fmt.Errorf("cannot verify: no signature present")
	}
	if pkt.Flags&FlagSignatureIncluded == 0 {
		return fmt.Errorf("cannot verify: FlagSignatureIncluded not set")
	}
	return nil
}

// marshalWithZeroedSignature marshals the packet with signature zeroed for verification.
// Restores the original signature after marshaling.
func marshalWithZeroedSignature(pkt *Packet) ([]byte, error) {
	originalSig := pkt.Signature
	sigLen := len(originalSig)

	// Zero signature for marshaling
	pkt.Signature = make([]byte, sigLen)
	data, err := pkt.Marshal()
	pkt.Signature = originalSig // Restore immediately

	if err != nil {
		return nil, fmt.Errorf("marshal for verification: %w", err)
	}

	// Zero signature bytes in marshaled data
	sigOffset := findSignatureOffset(pkt)
	if sigOffset+sigLen > len(data) {
		return nil, fmt.Errorf("signature offset+length (%d) exceeds data length (%d)", sigOffset+sigLen, len(data))
	}

	for i := 0; i < sigLen; i++ {
		data[sigOffset+i] = 0
	}

	return data, nil
}

// validateOfflineSignatureInputs checks that all required parameters are non-nil.
// Returns an error describing which parameter is missing.
func validateOfflineSignatureInputs(offsig *OfflineSig, dest *go_i2cp.Destination, crypto *go_i2cp.Crypto) error {
	if offsig == nil {
		return fmt.Errorf("offline signature is nil")
	}
	if dest == nil {
		return fmt.Errorf("destination is nil")
	}
	if crypto == nil {
		return fmt.Errorf("crypto is nil")
	}
	if len(offsig.TransientPublicKey) == 0 {
		return fmt.Errorf("transient public key is empty")
	}
	return nil
}

// checkOfflineSignatureExpiration verifies the offline signature has not expired.
// Returns an error if current time exceeds the signature's expiration timestamp.
func checkOfflineSignatureExpiration(offsig *OfflineSig) error {
	if time.Now().Unix() > int64(offsig.Expires) {
		return fmt.Errorf("offline signature expired at %d, current time %d",
			offsig.Expires, time.Now().Unix())
	}
	return nil
}

// buildOfflineSignatureData constructs the byte sequence that was signed by the destination.
// Format per I2P specification: Expires (4 bytes) + TransientSigType (2 bytes) + TransientPublicKey (variable).
func buildOfflineSignatureData(offsig *OfflineSig) []byte {
	toSign := make([]byte, 0, 6+len(offsig.TransientPublicKey))

	// Add expires timestamp (4 bytes, big-endian)
	var expiresBuf [4]byte
	binary.BigEndian.PutUint32(expiresBuf[:], offsig.Expires)
	toSign = append(toSign, expiresBuf[:]...)

	// Add transient signature type (2 bytes, big-endian)
	var typeBuf [2]byte
	binary.BigEndian.PutUint16(typeBuf[:], offsig.TransientSigType)
	toSign = append(toSign, typeBuf[:]...)

	// Add transient public key
	toSign = append(toSign, offsig.TransientPublicKey...)

	return toSign
}

// validateDestSignatureFormat checks that the destination signature has valid format.
// Returns an error if the signature length is wrong or contains all zeros.
func validateDestSignatureFormat(destSignature []byte) error {
	if len(destSignature) != 64 {
		return fmt.Errorf("invalid dest signature length: expected 64, got %d", len(destSignature))
	}

	// Validate signature is not all zeros (basic sanity check)
	for _, b := range destSignature {
		if b != 0 {
			return nil
		}
	}
	return fmt.Errorf("dest signature is all zeros")
}

// VerifyOfflineSignature verifies an offline signature (LS2) by checking that:
//  1. The signature has not expired
//  2. The destination's signing key properly signed the transient key
//
// Offline signatures allow a destination to delegate signing authority to a
// transient key with an expiration time. This is used in LeaseSet2 (LS2)
// destinations for key rotation and improved security.
//
// The signed data format per I2P specification:
//   - Expires: 4 bytes (Unix timestamp)
//   - TransientSigType: 2 bytes (signature type)
//   - TransientPublicKey: variable length (based on signature type)
//
// Requirements:
//   - offsig must not be nil
//   - dest must not be nil
//   - crypto must not be nil for key operations
//
// Returns error if:
//   - Signature has expired (current time > offsig.Expires)
//   - Signature verification fails
//   - Input parameters are invalid
func VerifyOfflineSignature(offsig *OfflineSig, dest *go_i2cp.Destination, crypto *go_i2cp.Crypto) error {
	if err := validateOfflineSignatureInputs(offsig, dest, crypto); err != nil {
		return err
	}

	if err := checkOfflineSignatureExpiration(offsig); err != nil {
		return err
	}

	// Build the data that was signed by the destination
	toSign := buildOfflineSignatureData(offsig)

	// Validate the destination signature format
	if err := validateDestSignatureFormat(offsig.DestSignature); err != nil {
		return err
	}

	// Use the destination's signing public key for verification
	// The destination contains an Ed25519 signing keypair
	signingKeyPair := dest.SigningPublicKey()
	if signingKeyPair == nil {
		return fmt.Errorf("destination has no signing public key")
	}

	// Get the raw Ed25519 public key (32 bytes)
	pubKey := signingKeyPair.PublicKey()
	if len(pubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid signing public key size: expected %d, got %d",
			ed25519.PublicKeySize, len(pubKey))
	}

	// Verify the signature using the standard library ed25519
	// The destination signed: Expires || TransientSigType || TransientPublicKey
	if !ed25519.Verify(pubKey, toSign, offsig.DestSignature) {
		return fmt.Errorf("offline signature verification failed: signature does not match")
	}

	return nil
}

// findSignatureOffset calculates the byte offset where the signature field
// begins in a marshaled packet.
//
// Packet header layout (all integers big-endian):
//
//	Offset 0-3:   SendStreamID (4 bytes)
//	Offset 4-7:   RecvStreamID (4 bytes)
//	Offset 8-11:  SequenceNum (4 bytes)
//	Offset 12-15: AckThrough (4 bytes)
//	Offset 16:    NACKCount (1 byte) = N
//	Offset 17:    NACKs (N × 4 bytes, variable)
//	After NACKs:  ResendDelay (1 byte)
//	After that:   Flags (2 bytes)
//	After that:   OptionSize (2 bytes)
//	After that:   OptionData (variable, includes signature as last field)
//
// Base header size (with 0 NACKs) = 16 + 1 + 0 + 1 + 2 + 2 = 22 bytes
// With N NACKs: 22 + (N × 4) bytes to reach option data
//
// Within option data, fields appear in this order (per spec):
//  1. OptionalDelay (2 bytes, if FlagDelayRequested)
//  2. FROM destination (387+ bytes, if FlagFromIncluded)
//  3. MaxPacketSize (2 bytes, if FlagMaxPacketSizeIncluded)
//  4. OfflineSignature (variable, if FlagOfflineSignature)
//  5. Signature (last field, if FlagSignatureIncluded)
//
// The signature is always the last field in option data.
func findSignatureOffset(pkt *Packet) int {
	// Base offset: 22 bytes for minimum header (0 NACKs case)
	// This includes: SendStreamID(4) + RecvStreamID(4) + SequenceNum(4) +
	// AckThrough(4) + NACKCount(1) + ResendDelay(1) + Flags(2) + OptionSize(2)
	offset := 22

	// Add space for NACKs (each NACK is 4 bytes)
	// NACKs appear between NACKCount and ResendDelay in the wire format
	offset += len(pkt.NACKs) * 4

	// Option data fields in spec order (must match packet.go marshaling):
	// 1. OptionalDelay (2 bytes if FlagDelayRequested)
	if pkt.Flags&FlagDelayRequested != 0 {
		offset += 2
	}

	// 2. FROM destination (387+ bytes if FlagFromIncluded)
	if pkt.Flags&FlagFromIncluded != 0 && pkt.FromDestination != nil {
		// Calculate destination size by marshaling it
		stream := go_i2cp.NewStream(make([]byte, 0, 512))
		err := pkt.FromDestination.WriteToMessage(stream)
		if err == nil {
			offset += len(stream.Bytes())
		} else {
			// Fallback to standard size if marshaling fails
			offset += 387
		}
	}

	// 3. MaxPacketSize (2 bytes if FlagMaxPacketSizeIncluded)
	if pkt.Flags&FlagMaxPacketSizeIncluded != 0 {
		offset += 2
	}

	// 4. OfflineSignature (variable if FlagOfflineSignature)
	// Format: Expires(4) + TransientSigType(2) + TransientPublicKey(variable) + DestSignature(variable)
	if pkt.Flags&FlagOfflineSignature != 0 && pkt.OfflineSignature != nil {
		transientKeyLen := getPublicKeyLength(pkt.OfflineSignature.TransientSigType)
		destSigLen := getSignatureLength(pkt.FromDestination)
		offset += 4 + 2 + transientKeyLen + destSigLen
	}

	// 5. Signature is at current offset (last field)
	return offset
}
