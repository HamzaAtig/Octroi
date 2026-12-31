// Package antivirus asks a scanner whether an uploaded file may be kept.
package antivirus

import (
	"bufio"
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"regexp"
	"strings"
	"time"
)

// Kind is what the scanner says of a file.
type Kind string

const (
	Clean      Kind = "CLEAN"
	Suspicious Kind = "SUSPICIOUS"
	Infected   Kind = "INFECTED"
	// Failed means no verdict came back. The file is refused: the scan fails closed.
	Failed Kind = "ERROR"
)

// Verdict is the answer of a scan. Detail is the signature found, or why the scan failed.
type Verdict struct {
	Kind   Kind
	Detail string
}

// Allowed reports whether the file may be kept.
func (v Verdict) Allowed() bool { return v.Kind == Clean || v.Kind == Suspicious }

// Scanner scans one file.
type Scanner interface {
	Scan(ctx context.Context, filename string, content []byte) Verdict
}

// None scans nothing and calls every file clean. For a development machine.
type None struct{}

func (None) Scan(context.Context, string, []byte) Verdict { return Verdict{Kind: Clean} }

// Clamd sends the file to a clamd daemon with the INSTREAM command and reads its verdict.
// Anything that stops a clean verdict from coming back (clamd down, a timeout, a reply that is
// not understood) is a failed scan, and a failed scan refuses the file.
type Clamd struct {
	Address string
	Timeout time.Duration
	// MaxBytes is the most this client sends. A larger file is not scanned, and is refused.
	MaxBytes int64
}

const chunk = 32 * 1024

func (c Clamd) Scan(ctx context.Context, filename string, content []byte) Verdict {
	reply, err := c.ask(ctx, content)
	if err != nil {
		slog.Warn("antivirus: scan failed", "filename", filename, "error", err.Error())
		return Verdict{Kind: Failed, Detail: "scanner-unavailable"}
	}
	return interpret(reply)
}

func (c Clamd) ask(ctx context.Context, content []byte) (string, error) {
	if int64(len(content)) > c.MaxBytes {
		return "size-limit-exceeded", nil
	}
	dialer := net.Dialer{Timeout: c.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", c.Address)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(c.Timeout)); err != nil {
		return "", err
	}
	out := bufio.NewWriter(conn)
	// The z prefix asks for a reply that ends with a zero byte.
	if _, err := out.WriteString("zINSTREAM\x00"); err != nil {
		return "", err
	}
	// Each chunk is its size on four bytes, then its bytes. A chunk of size zero ends the stream.
	size := make([]byte, 4)
	for rest := content; len(rest) > 0; {
		n := min(len(rest), chunk)
		binary.BigEndian.PutUint32(size, uint32(n))
		if _, err := out.Write(size); err != nil {
			return "", err
		}
		if _, err := out.Write(rest[:n]); err != nil {
			return "", err
		}
		rest = rest[n:]
	}
	if _, err := out.Write([]byte{0, 0, 0, 0}); err != nil {
		return "", err
	}
	if err := out.Flush(); err != nil {
		return "", err
	}
	// The reply is one short line. A daemon that sends more is not answered for ever.
	reply := make([]byte, 0, 128)
	one := make([]byte, 1)
	for len(reply) < 4096 {
		if _, err := conn.Read(one); err != nil {
			if len(reply) > 0 {
				break
			}
			return "", err
		}
		if one[0] == 0 || one[0] == '\n' {
			break
		}
		reply = append(reply, one[0])
	}
	return strings.TrimSpace(string(reply)), nil
}

var (
	streamPrefix = regexp.MustCompile(`^stream:\s*`)
	foundSuffix  = regexp.MustCompile(`\s*FOUND$`)
)

func interpret(reply string) Verdict {
	switch {
	case reply == "size-limit-exceeded":
		return Verdict{Kind: Failed, Detail: reply}
	case strings.HasSuffix(reply, "OK"):
		return Verdict{Kind: Clean}
	case strings.Contains(reply, "FOUND"):
		return Verdict{Kind: Infected, Detail: foundSuffix.ReplaceAllString(streamPrefix.ReplaceAllString(reply, ""), "")}
	case strings.Contains(strings.ToLower(reply), "size limit"):
		return Verdict{Kind: Suspicious, Detail: "size-limit"}
	case reply == "":
		return Verdict{Kind: Failed, Detail: "no-reply"}
	}
	return Verdict{Kind: Failed, Detail: reply}
}
