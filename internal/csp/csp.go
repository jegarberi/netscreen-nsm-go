// Package csp implements the 4-byte length-prefixed framing used on NSM TCP
// sockets (tcpPlug / CSPHeader).
//
// Framing: each frame is a u32 big-endian length followed by that many body
// bytes. Note that on a ScreenOS device connection to port 7800, the initial
// 4-byte frame 81 00 01 02 is a Protocol Edition Tag (PET, tcpPlugSendProtocolEditionTag)
// selecting the nsCryptoMTMPlug stack — NOT a CSP heartbeat — and receives no
// reply. Actual CSP/NthConn heartbeats run inside the established tunnel.
package csp

import (
	"encoding/binary"
	"errors"
	"io"
)

// CSP opcodes (low 7 bits of the header's top byte).
const (
	OpNOOP        = 0x00
	OpHB          = 0x01
	OpHBResp      = 0x02
	OpInitiate    = 0x03
	OpInitiateRes = 0x04
	OpFlow        = 0x05
	OpData        = 0x06
	OpDisc        = 0x07
	OpDiag        = 0x08
	OpTunnel      = 0x09
)

// FlagBit is set in the top byte of a control frame.
const FlagBit = 0x80

// ReadFrame reads one length-prefixed frame.
func ReadFrame(r io.Reader) ([]byte, error) {
	var lb [4]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(lb[:])
	if n > 1<<24 {
		return nil, errors.New("csp frame too large")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body, nil
}

// WriteFrame writes one length-prefixed frame.
func WriteFrame(w io.Writer, body []byte) error {
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(body)))
	if _, err := w.Write(lb[:]); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

// Opcode returns the CSP opcode from a frame's first byte, masking the flag bit.
// It returns -1 for an empty frame.
func Opcode(body []byte) int {
	if len(body) == 0 {
		return -1
	}
	return int(body[0] & 0x7F)
}

// Control builds a 4-byte CSP control frame body for an opcode (no flag bit).
func Control(op int) []byte {
	b := make([]byte, 4)
	b[0] = byte(op)
	return b
}

// HBResp is the heartbeat response frame body (opcode in the top byte).
func HBResp() []byte {
	b := make([]byte, 4)
	b[0] = OpHBResp
	return b
}
