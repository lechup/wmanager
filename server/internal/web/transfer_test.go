package web

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"time"
)

// slowPanel is the panel served as the server serves it, but with read and write timeouts of slowTimeout (the
// server's are 30 and 90 seconds) and small socket buffers: what a browser sending or reading slowly hasn't done by
// then is cut off, unless the handler moves the connection's deadlines on (transfer.go). Its requests go with a
// browser's session.
type slowPanel struct {
	srv *httptest.Server
	b   *browser
}

const slowTimeout = time.Second

func newSlowPanel(b *browser) *slowPanel {
	b.e.t.Helper()
	srv := httptest.NewUnstartedServer(b.e.srv.Config.Handler)
	srv.Config.ReadTimeout, srv.Config.WriteTimeout = slowTimeout, slowTimeout
	srv.Listener = smallBuffers{srv.Listener}
	srv.StartTLS()
	b.e.t.Cleanup(srv.Close)
	return &slowPanel{srv: srv, b: b}
}

// smallBuffers gives each connection a small send buffer: an answer is written only as fast as it is read.
type smallBuffers struct{ net.Listener }

func (l smallBuffers) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetWriteBuffer(16 << 10)
	}
	return c, err
}

// do sends a request with the browser's session, its body (if any) at 16 KiB each 10 ms, and reads its answer as
// slowly, through a small receive buffer: some seconds for a few MB, several times slowTimeout. err is the request's,
// or the answer's cut short.
func (p *slowPanel) do(method, path, contentType string, body []byte) (int, []byte, error) {
	var in io.Reader
	if body != nil {
		in = &slowReader{bytes.NewReader(body)}
	}
	req, err := http.NewRequest(method, p.srv.URL+path, in)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.ContentLength = int64(len(body))
		req.Header.Set("Content-Type", contentType)
	}
	req.AddCookie(&http.Cookie{Name: CookieName, Value: p.b.cookie()})
	tr := p.srv.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if tc, ok := c.(*net.TCPConn); ok {
			tc.SetReadBuffer(16 << 10)
		}
		return c, err
	}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: time.Minute}).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(&slowReader{resp.Body})
	return resp.StatusCode, out, err
}

// slowReader reads 16 KiB at most each 10 ms.
type slowReader struct{ r io.Reader }

func (s *slowReader) Read(b []byte) (int, error) {
	time.Sleep(10 * time.Millisecond)
	return s.r.Read(b[:min(len(b), 16<<10)])
}
