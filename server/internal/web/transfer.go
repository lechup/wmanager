package web

import (
	"io"
	"net/http"
	"time"
)

// A large download or upload of the panel's (an installer, the file a run left, a CSV file or a certificate given)
// goes on over a slow link for as long as it takes, at least transferPace bytes in each transferIdle: the server's
// read and write timeouts (30 and 90 seconds from the request's start, cmd/wmanager-server) are moved on while it
// does, as for the agents' files (agentapi.SendIdle) and the company's export (exportWrite).
const (
	transferIdle = time.Minute
	transferPace = 1 << 20
)

// pacedWriter writes an answer transferPace bytes at a time, the connection's deadlines moved on before each: its
// write deadline, and its read deadline, which the server's read of the connection while the answer is written (to
// tell a browser gone) would otherwise meet at the read timeout and end the request's context with, and the
// database reads of a run's file with it.
type pacedWriter struct {
	w  io.Writer
	rc *http.ResponseController
}

func newPacedWriter(w http.ResponseWriter) pacedWriter {
	return pacedWriter{w: w, rc: http.NewResponseController(w)}
}

func (p pacedWriter) Write(b []byte) (int, error) {
	written := 0
	for len(b) > 0 {
		part := b[:min(len(b), transferPace)]
		p.rc.SetWriteDeadline(time.Now().Add(transferIdle))
		p.rc.SetReadDeadline(time.Now().Add(transferIdle))
		n, err := p.w.Write(part)
		written += n
		if err != nil {
			return written, err
		}
		b = b[n:]
	}
	return written, nil
}

// pacedBody moves the connection's read deadline on each time transferPace more bytes of a form have come, and its
// write deadline with it, for the answer that follows the form's last part.
type pacedBody struct {
	io.ReadCloser
	rc   *http.ResponseController
	read int
}

func newPacedBody(w http.ResponseWriter, body io.ReadCloser) *pacedBody {
	p := &pacedBody{ReadCloser: body, rc: http.NewResponseController(w)}
	p.more()
	return p
}

func (p *pacedBody) more() {
	p.rc.SetReadDeadline(time.Now().Add(transferIdle))
	p.rc.SetWriteDeadline(time.Now().Add(2 * transferIdle))
}

func (p *pacedBody) Read(b []byte) (int, error) {
	n, err := p.ReadCloser.Read(b)
	if p.read += n; p.read >= transferPace || err != nil {
		p.read = 0
		p.more()
	}
	return n, err
}
