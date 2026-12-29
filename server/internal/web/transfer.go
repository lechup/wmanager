package web

import (
	"io"
	"net/http"
	"time"
)

// A large download or upload of the panel's (an installer, the file a run left, a CSV file or a certificate given)
// goes on over a slow link for as long as it takes, at least transferPace bytes in each transferIdle: the server's
// read and write timeouts (30 and 90 seconds from the request's start, cmd/wmanager-server) are moved on while it
// does, as for the agents' files (agentapi.SendIdle) and the company's export (exportWrite). So does the company's
// audit log as JSON lines or CSV (auditExport), written as it is read.
const (
	transferIdle = time.Minute
	transferPace = 1 << 20
)

// pacedWriter writes an answer transferPace bytes at a time, however it is given (one large write, or many small
// ones), the connection's deadlines moved on before each: its write deadline, and its read deadline, which the
// server's read of the connection while the answer is written (to tell a browser gone) would otherwise meet at the
// read timeout and end the request's context with, and the database reads of a run's file or of the audit log with
// it. Small writes don't move them on each: a browser takes transferPace bytes in each transferIdle, or is cut off.
type pacedWriter struct {
	w    io.Writer
	rc   *http.ResponseController
	left int // what is written before the deadlines are moved on again
}

func newPacedWriter(w http.ResponseWriter) *pacedWriter {
	return &pacedWriter{w: w, rc: http.NewResponseController(w)}
}

func (p *pacedWriter) Write(b []byte) (int, error) {
	written := 0
	for len(b) > 0 {
		if p.left <= 0 {
			p.rc.SetWriteDeadline(time.Now().Add(transferIdle))
			p.rc.SetReadDeadline(time.Now().Add(transferIdle))
			p.left = transferPace
		}
		n, err := p.w.Write(b[:min(len(b), p.left)])
		written += n
		p.left -= n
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
