// Package wire implements bounded JSON control framing. Application payloads
// are not framed; Read consumes exactly one frame and never reads ahead.
package wire

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const MaxFrame = 64 * 1024

func Read(r io.Reader, out any) error {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	return readPayload(r, header, out)
}

// ReadIdle permits an idle control channel, but once a frame begins the
// remainder must arrive within timeout. A partial frame cannot stall it.
func ReadIdle(conn net.Conn, timeout time.Duration, out any) error {
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:1]); err != nil {
		return err
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	defer conn.SetReadDeadline(time.Time{})
	if _, err := io.ReadFull(conn, header[1:]); err != nil {
		return err
	}
	return readPayload(conn, header, out)
}

func readPayload(r io.Reader, header [4]byte, out any) error {
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > MaxFrame {
		return fmt.Errorf("invalid control frame length: %d", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing control JSON")
	}
	return nil
}

func Write(w io.Writer, message any) error {
	payload, err := json.Marshal(message)
	if err != nil {
		return err
	}
	if len(payload) > MaxFrame {
		return errors.New("control frame exceeds limit")
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(payload)))
	if err := write(w, header[:]); err != nil {
		return err
	}
	return write(w, payload)
}

func write(w io.Writer, p []byte) error {
	n, err := w.Write(p)
	if err != nil {
		return err
	}
	if n != len(p) {
		return io.ErrShortWrite
	}
	return nil
}

// Message is the protocol's bounded control envelope. Each operation validates
// its required fields before acting.
type Message struct {
	Type      string   `json:"type"`
	Name      string   `json:"name,omitempty"`
	Port      uint16   `json:"port,omitempty"`
	Endpoint  string   `json:"endpoint,omitempty"`
	Endpoints []string `json:"endpoints,omitempty"`
}
