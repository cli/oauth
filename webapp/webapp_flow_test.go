package webapp

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestFlow_BrowserURL(t *testing.T) {
	server := &localServer{
		listener: &fakeListener{
			addr: &net.TCPAddr{Port: 12345},
		},
	}

	type fields struct {
		server   *localServer
		clientID string
		state    string
	}
	type args struct {
		baseURL string
		params  BrowserParams
	}
	tests := []struct {
		name    string
		fields  fields
		args    args
		want    string
		wantErr bool
	}{
		{
			name: "happy path",
			fields: fields{
				server: server,
				state:  "xy/z",
			},
			args: args{
				baseURL: "https://github.com/authorize",
				params: BrowserParams{
					ClientID:    "CLIENT-ID",
					RedirectURI: "http://127.0.0.1/hello",
					Scopes:      []string{"repo", "read:org"},
					AllowSignup: true,
				},
			},
			want:    "https://github.com/authorize?client_id=CLIENT-ID&redirect_uri=http%3A%2F%2F127.0.0.1%3A12345%2Fhello&scope=repo+read%3Aorg&state=xy%2Fz",
			wantErr: false,
		},
		{
			name: "happy path with audience",
			fields: fields{
				server: server,
				state:  "xy/z",
			},
			args: args{
				baseURL: "https://github.com/authorize",
				params: BrowserParams{
					ClientID:    "CLIENT-ID",
					RedirectURI: "http://127.0.0.1/hello",
					Scopes:      []string{"repo", "read:org"},
					AllowSignup: true,
					Audience:    "https://api.github.com",
				},
			},
			want: "https://github.com/authorize?audience=https%3A%2F%2Fapi.github.com&client_id=CLIENT-ID&redirect_uri=http%3A%2F%2F127.0.0.1%3A12345%2Fhello&scope=repo+read%3Aorg&state=xy%2Fz",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			flow := &Flow{
				server:   tt.fields.server,
				clientID: tt.fields.clientID,
				state:    tt.fields.state,
			}
			got, err := flow.BrowserURL(tt.args.baseURL, tt.args.params)
			if (err != nil) != tt.wantErr {
				t.Errorf("Flow.BrowserURL() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("Flow.BrowserURL() = %v, want %v", got, tt.want)
			}
		})
	}
}

type apiStub struct {
	status      int
	body        string
	contentType string
}

type postArgs struct {
	url    string
	params url.Values
}

type apiClient struct {
	stubs []apiStub
	calls []postArgs

	postCount int
}

func (c *apiClient) PostForm(u string, params url.Values) (*http.Response, error) {
	stub := c.stubs[c.postCount]
	c.calls = append(c.calls, postArgs{url: u, params: params})
	c.postCount++
	return &http.Response{
		Body: io.NopCloser(bytes.NewBufferString(stub.body)),
		Header: http.Header{
			"Content-Type": {stub.contentType},
		},
		StatusCode: stub.status,
	}, nil
}

func TestFlow_AccessToken(t *testing.T) {
	server := &localServer{
		listener: &fakeListener{
			addr: &net.TCPAddr{Port: 12345},
		},
		resultChan: make(chan CodeResponse),
	}

	flow := Flow{
		server:   server,
		clientID: "CLIENT-ID",
		state:    "xy/z",
	}

	client := &apiClient{
		stubs: []apiStub{
			{
				body:        "access_token=ATOKEN&token_type=bearer&scope=repo+gist",
				status:      200,
				contentType: "application/x-www-form-urlencoded; charset=utf-8",
			},
		},
	}

	go func() {
		server.resultChan <- CodeResponse{
			Code:  "ABC-123",
			State: "xy/z",
		}
	}()

	token, err := flow.Wait(context.Background(), client, "https://github.com/access_token", WaitOptions{ClientSecret: "OAUTH-SEKRIT"})
	if err != nil {
		t.Fatalf("AccessToken() error: %v", err)
	}

	if len(client.calls) != 1 {
		t.Fatalf("expected 1 HTTP POST, got %d", len(client.calls))
	}
	apiPost := client.calls[0]
	if apiPost.url != "https://github.com/access_token" {
		t.Errorf("HTTP POST to %q", apiPost.url)
	}
	if params := apiPost.params.Encode(); params != "client_id=CLIENT-ID&client_secret=OAUTH-SEKRIT&code=ABC-123&state=xy%2Fz" {
		t.Errorf("HTTP POST params: %v", params)
	}

	if token.Token != "ATOKEN" {
		t.Errorf("Token = %q", token.Token)
	}
}

func TestFlow_Wait_contextCanceled(t *testing.T) {
	flow, err := InitFlow()
	if err != nil {
		t.Fatalf("InitFlow() error: %v", err)
	}

	serverDone := make(chan struct{})
	go func() {
		_ = flow.StartServer(nil)
		close(serverDone)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	token, err := flow.Wait(ctx, http.DefaultClient, "https://github.com/access_token", WaitOptions{})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Wait() error = %v, want %v", err, context.Canceled)
	}
	if token != nil {
		t.Errorf("Wait() = %v, want nil", token)
	}

	select {
	case <-serverDone:
	case <-time.After(5 * time.Second):
		_ = flow.server.Close()
		t.Fatal("the server is still running after Wait() returned")
	}
}

func TestFlow_Wait_afterCancel(t *testing.T) {
	flow, err := InitFlow()
	if err != nil {
		t.Fatalf("InitFlow() error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	waitErrs := make(chan error, 2)
	wait := func(ctx context.Context) {
		_, err := flow.Wait(ctx, http.DefaultClient, "https://github.com/access_token", WaitOptions{})
		waitErrs <- err
	}

	// One waiter is already blocked when the flow is canceled and the other one comes later.
	go wait(context.Background())
	cancel()
	if _, err := flow.Wait(ctx, http.DefaultClient, "https://github.com/access_token", WaitOptions{}); !errors.Is(err, context.Canceled) {
		t.Errorf("Wait() error = %v, want %v", err, context.Canceled)
	}
	go wait(context.Background())

	for i := 0; i < 2; i++ {
		select {
		case err := <-waitErrs:
			if !errors.Is(err, errServerStopped) {
				t.Errorf("Wait() error = %v, want %v", err, errServerStopped)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Wait() is still blocked after the flow was canceled")
		}
	}
}

func TestFlow_Wait_cancelClosesConnections(t *testing.T) {
	flow, err := InitFlow()
	if err != nil {
		t.Fatalf("InitFlow() error: %v", err)
	}
	flow.server.CallbackPath = "/callback"
	go func() { _ = flow.StartServer(nil) }()

	conn, err := net.Dial("tcp4", flow.server.listener.Addr().String())
	if err != nil {
		t.Fatalf("Dial() error: %v", err)
	}
	defer conn.Close()

	// The response shows that the server has accepted the connection, which is then kept alive.
	reader := bufio.NewReader(conn)
	if _, err := io.WriteString(conn, "GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"); err != nil {
		t.Fatalf("Write() error: %v", err)
	}
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("ReadResponse() error: %v", err)
	}
	_ = resp.Body.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = flow.Wait(ctx, http.DefaultClient, "https://github.com/access_token", WaitOptions{})

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = reader.ReadByte()
	var netErr net.Error
	if err == nil || errors.As(err, &netErr) && netErr.Timeout() {
		t.Errorf("the connection is still open after Wait() returned: %v", err)
	}
}
