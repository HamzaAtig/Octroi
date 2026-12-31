package antivirus

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// daemon is a clamd that reads one INSTREAM command, checks its framing, and answers reply.
// It gives back the bytes it was sent.
func daemon(t *testing.T, reply string) (address string, received func() []byte) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	got := make(chan []byte, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		in := bufio.NewReader(conn)
		command, _ := in.ReadString(0)
		var file bytes.Buffer
		if command == "zINSTREAM\x00" {
			for {
				var size uint32
				if binary.Read(in, binary.BigEndian, &size) != nil || size == 0 {
					break
				}
				if _, err := io.CopyN(&file, in, int64(size)); err != nil {
					break
				}
			}
		}
		got <- file.Bytes()
		_, _ = conn.Write([]byte(reply))
	}()
	return listener.Addr().String(), func() []byte {
		select {
		case b := <-got:
			return b
		case <-time.After(2 * time.Second):
			t.Fatal("the daemon received nothing")
			return nil
		}
	}
}

func TestClamdVerdicts(t *testing.T) {
	cases := []struct {
		reply   string
		kind    Kind
		detail  string
		allowed bool
	}{
		{"stream: OK\x00", Clean, "", true},
		{"stream: Win.Test.EICAR_HDB-1 FOUND\x00", Infected, "Win.Test.EICAR_HDB-1", false},
		{"INSTREAM size limit exceeded. ERROR\n", Suspicious, "size-limit", true},
		{"UNKNOWN COMMAND\x00", Failed, "UNKNOWN COMMAND", false},
		{"", Failed, "scanner-unavailable", false},
	}
	for _, c := range cases {
		address, _ := daemon(t, c.reply)
		v := Clamd{Address: address, Timeout: 2 * time.Second, MaxBytes: 1 << 20}.Scan(context.Background(), "a.txt", []byte("hello"))
		if v.Kind != c.kind || v.Detail != c.detail || v.Allowed() != c.allowed {
			t.Errorf("reply %q: got %+v allowed %v", c.reply, v, v.Allowed())
		}
	}
}

// The whole file reaches the daemon, in chunks, each one behind its size.
func TestClamdSendsTheWholeFile(t *testing.T) {
	file := bytes.Repeat([]byte("0123456789abcdef"), 5000) // 80 000 bytes: three chunks
	address, received := daemon(t, "stream: OK\x00")
	v := Clamd{Address: address, Timeout: 2 * time.Second, MaxBytes: 1 << 20}.Scan(context.Background(), "big.txt", file)
	if v.Kind != Clean {
		t.Fatalf("verdict: %+v", v)
	}
	if got := received(); !bytes.Equal(got, file) {
		t.Fatalf("the daemon received %d bytes, the file has %d", len(got), len(file))
	}
}

// No verdict, no file: the scan fails closed.
func TestClamdFailsClosed(t *testing.T) {
	listener, _ := net.Listen("tcp", "127.0.0.1:0")
	address := listener.Addr().String()
	listener.Close()
	if v := (Clamd{Address: address, Timeout: time.Second, MaxBytes: 1 << 20}).Scan(context.Background(), "a.txt", []byte("x")); v.Allowed() || v.Detail != "scanner-unavailable" {
		t.Fatalf("daemon down: %+v", v)
	}
	// A daemon that accepts and never answers.
	silent, _ := net.Listen("tcp", "127.0.0.1:0")
	defer silent.Close()
	go func() {
		if conn, err := silent.Accept(); err == nil {
			defer conn.Close()
			time.Sleep(2 * time.Second)
		}
	}()
	start := time.Now()
	v := Clamd{Address: silent.Addr().String(), Timeout: 200 * time.Millisecond, MaxBytes: 1 << 20}.Scan(context.Background(), "a.txt", []byte("x"))
	if v.Allowed() || time.Since(start) > time.Second {
		t.Fatalf("silent daemon: %+v after %v", v, time.Since(start))
	}
	// A file over what the client sends is not scanned, and is refused.
	if v := (Clamd{Address: address, Timeout: time.Second, MaxBytes: 4}).Scan(context.Background(), "a.txt", []byte("12345")); v.Allowed() || v.Detail != "size-limit-exceeded" {
		t.Fatalf("over the limit: %+v", v)
	}
	if !(None{}).Scan(context.Background(), "a.txt", nil).Allowed() {
		t.Fatal("the scanner that scans nothing refused a file")
	}
}
