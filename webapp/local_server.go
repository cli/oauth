package webapp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
)

var errServerStopped = errors.New("the local server was stopped")

// CodeResponse represents the code received by the local server's callback handler.
type CodeResponse struct {
	Code  string
	State string
}

// bindLocalServer initializes a LocalServer that will listen on a randomly available TCP port.
func bindLocalServer() (*localServer, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}

	return &localServer{
		listener:   listener,
		resultChan: make(chan CodeResponse, 1),
		stopped:    make(chan struct{}),
	}, nil
}

type localServer struct {
	CallbackPath     string
	WriteSuccessHTML func(w io.Writer)

	resultChan chan (CodeResponse)
	listener   net.Listener

	httpServer http.Server
	stopOnce   sync.Once
	stopped    chan struct{}
}

func (s *localServer) Port() int {
	return s.listener.Addr().(*net.TCPAddr).Port
}

func (s *localServer) Close() error {
	return s.listener.Close()
}

// Stop aborts the flow: it closes the listener and all connections, and makes WaitForCode return.
func (s *localServer) Stop() {
	s.stopOnce.Do(func() {
		close(s.stopped)
		_ = s.Close()
		_ = s.httpServer.Close()
	})
}

func (s *localServer) Serve() error {
	s.httpServer.Handler = s
	return s.httpServer.Serve(s.listener)
}

func (s *localServer) WaitForCode(ctx context.Context) (CodeResponse, error) {
	select {
	case <-ctx.Done():
		return CodeResponse{}, ctx.Err()
	case <-s.stopped:
		if err := ctx.Err(); err != nil {
			return CodeResponse{}, err
		}
		return CodeResponse{}, errServerStopped
	case code := <-s.resultChan:
		return code, nil
	}
}

// ServeHTTP implements http.Handler.
func (s *localServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.CallbackPath != "" && r.URL.Path != s.CallbackPath {
		w.WriteHeader(404)
		return
	}
	defer func() {
		_ = s.Close()
	}()

	params := r.URL.Query()
	select {
	case s.resultChan <- CodeResponse{
		Code:  params.Get("code"),
		State: params.Get("state"),
	}:
	case <-s.stopped:
		return
	}

	w.Header().Add("content-type", "text/html")
	if s.WriteSuccessHTML != nil {
		s.WriteSuccessHTML(w)
	} else {
		defaultSuccessHTML(w)
	}
}

func defaultSuccessHTML(w io.Writer) {
	fmt.Fprintf(w, "<p>You may now close this page and return to the client app.</p>")
}
