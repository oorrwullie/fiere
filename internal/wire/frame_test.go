package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type message struct {
	Type string `json:"type"`
}

func TestFrameLeavesRawBytesUnread(t *testing.T) {
	var b bytes.Buffer
	want := message{Type: "CONNECT"}
	if err := Write(&b, want); err != nil {
		t.Fatal(err)
	}
	raw := []byte{0, 0xff, 3, 4}
	b.Write(raw)
	var got message
	if err := Read(&b, &got); err != nil || got != want {
		t.Fatalf("frame: %+v, %v", got, err)
	}
	if !bytes.Equal(b.Bytes(), raw) {
		t.Fatal("frame consumed application bytes")
	}
}

func TestRejectMalformedFrames(t *testing.T) {
	for _, payload := range []string{"", "{", "{}{}", "{\"unexpected\":true}"} {
		var b bytes.Buffer
		binary.Write(&b, binary.BigEndian, uint32(len(payload)))
		b.WriteString(payload)
		var out message
		if err := Read(&b, &out); err == nil {
			t.Fatalf("accepted %q", payload)
		}
	}
	var b bytes.Buffer
	binary.Write(&b, binary.BigEndian, uint32(MaxFrame+1))
	if err := Read(&b, new(message)); err == nil {
		t.Fatal("accepted oversized frame")
	}
	if err := Write(io.Discard, strings.Repeat("x", MaxFrame)); err == nil {
		t.Fatal("wrote oversized frame")
	}
}

func TestTruncatedFrame(t *testing.T) {
	var b bytes.Buffer
	binary.Write(&b, binary.BigEndian, uint32(5))
	b.WriteString("{}")
	if err := Read(&b, new(message)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("got %v", err)
	}
}

func TestIdleControlFrameHasBoundedCompletionTime(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	done := make(chan error, 1)
	go func() {
		var message Message
		done <- ReadIdle(a, 50*time.Millisecond, &message)
	}()
	if _, err := b.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		var nerr net.Error
		if !errors.As(err, &nerr) || !nerr.Timeout() {
			t.Fatalf("partial control frame did not time out: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("partial frame blocked")
	}
}
