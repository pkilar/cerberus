package ldap

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// ldapStub is a minimal LDAP server speaking just enough BER to answer a bind
// and a search, so the real goldap client (and the way it reports errors) runs
// end to end in CI. It is deliberately dumb: a search handler decides each
// reply and may block, which is how tests hold a request in flight.
type ldapStub struct {
	ln net.Listener

	conns    atomic.Int32 // accepted TCP connections == client dials
	searches atomic.Int32 // search requests received, whether or not answered

	// onSearch picks the reply for one search. uid is the value of an
	// equality filter ("(uid=alice)" -> "alice") and "" for any other filter
	// (the health probe's "(objectClass=*)").
	onSearch func(uid string) stubReply

	done chan struct{} // closed at cleanup so a blocked handler can give up

	mu   sync.Mutex
	open []net.Conn
	wg   sync.WaitGroup
}

type stubReply struct {
	entries []stubEntry
	code    int  // result code in SearchResultDone
	hangup  bool // close the connection instead of answering
}

type stubEntry struct {
	dn    string
	attrs map[string][]string
}

func newLDAPStub(t *testing.T, onSearch func(uid string) stubReply) *ldapStub {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &ldapStub{ln: ln, onSearch: onSearch, done: make(chan struct{})}
	s.wg.Add(1)
	go s.acceptLoop()
	t.Cleanup(func() {
		close(s.done)
		_ = ln.Close()
		s.mu.Lock()
		for _, c := range s.open {
			_ = c.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
	return s
}

func (s *ldapStub) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func (s *ldapStub) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.conns.Add(1)
		s.mu.Lock()
		s.open = append(s.open, c)
		s.mu.Unlock()
		s.wg.Add(1)
		go s.serve(c)
	}
}

func (s *ldapStub) serve(c net.Conn) {
	defer s.wg.Done()
	defer func() { _ = c.Close() }()
	r := bufio.NewReader(c)
	for {
		tag, msg, err := readBER(r)
		if err != nil || tag != 0x30 {
			return
		}
		_, id, rest, ok := splitBER(msg)
		if !ok {
			return
		}
		opTag, op, _, ok := splitBER(rest)
		if !ok {
			return
		}
		switch opTag {
		case 0x60: // BindRequest -> success
			if _, err := c.Write(ldapMessage(id, berTLV(0x61, berEnum(0), berOctets(""), berOctets("")))); err != nil {
				return
			}
		case 0x63: // SearchRequest
			s.searches.Add(1)
			reply := s.onSearch(searchUID(op))
			if reply.hangup {
				return
			}
			var out []byte
			for _, e := range reply.entries {
				out = append(out, ldapMessage(id, berTLV(0x64, berOctets(e.dn), attrList(e.attrs)))...)
			}
			out = append(out, ldapMessage(id, berTLV(0x65, berEnum(reply.code), berOctets(""), berOctets("")))...)
			if _, err := c.Write(out); err != nil {
				return
			}
		default: // unbind and anything else: drop the connection
			return
		}
	}
}

// searchUID digs the asserted value out of an equalityMatch filter. A
// SearchRequest is: base, scope, deref, sizeLimit, timeLimit, typesOnly, filter.
func searchUID(op []byte) string {
	rest := op
	for range 6 {
		var ok bool
		_, _, rest, ok = splitBER(rest)
		if !ok {
			return ""
		}
	}
	tag, filter, _, ok := splitBER(rest)
	if !ok || tag != 0xa3 {
		return ""
	}
	_, _, rest, ok = splitBER(filter) // attribute description
	if !ok {
		return ""
	}
	_, val, _, ok := splitBER(rest)
	if !ok {
		return ""
	}
	return string(val)
}

func attrList(attrs map[string][]string) []byte {
	var list []byte
	for name, vals := range attrs {
		var set []byte
		for _, v := range vals {
			set = append(set, berOctets(v)...)
		}
		list = append(list, berTLV(0x30, berOctets(name), berTLV(0x31, set))...)
	}
	return berTLV(0x30, list)
}

func ldapMessage(id []byte, op []byte) []byte {
	return berTLV(0x30, berTLV(0x02, id), op)
}

func berTLV(tag byte, content ...[]byte) []byte {
	body := bytes.Join(content, nil)
	out := []byte{tag}
	switch n := len(body); {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, body...)
}

func berOctets(s string) []byte { return berTLV(0x04, []byte(s)) }
func berEnum(v int) []byte      { return berTLV(0x0a, []byte{byte(v)}) }

// readBER reads one definite-length TLV off r.
func readBER(r *bufio.Reader) (tag byte, val []byte, err error) {
	if tag, err = r.ReadByte(); err != nil {
		return 0, nil, err
	}
	b, err := r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	n := int(b)
	if b&0x80 != 0 {
		n = 0
		for range int(b & 0x7f) {
			c, err := r.ReadByte()
			if err != nil {
				return 0, nil, err
			}
			n = n<<8 | int(c)
		}
	}
	val = make([]byte, n)
	if _, err := io.ReadFull(r, val); err != nil {
		return 0, nil, err
	}
	return tag, val, nil
}

// splitBER peels the first TLV off an in-memory buffer.
func splitBER(b []byte) (tag byte, val, rest []byte, ok bool) {
	r := bufio.NewReader(bytes.NewReader(b))
	tag, val, err := readBER(r)
	if err != nil {
		return 0, nil, nil, false
	}
	rest, _ = io.ReadAll(r)
	return tag, val, rest, true
}

// logBuffer is a goroutine-safe sink for slog output; the stub's handler
// goroutines and the client log concurrently with the test reading it.
type logBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
