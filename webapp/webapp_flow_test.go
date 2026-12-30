package webapp

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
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

type errReader struct {
	err error
}

func (r errReader) Read([]byte) (int, error) {
	return 0, r.err
}

func TestInitFlow(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		flow, err := InitFlow()
		if err != nil {
			t.Fatalf("InitFlow() unexpected error: %v", err)
		}
		t.Cleanup(func() {
			_ = flow.server.Close()
		})

		if len(flow.state) != 20 {
			t.Errorf("len(flow.state) = %d, want 20", len(flow.state))
		}
		if flow.server.Port() <= 0 {
			t.Errorf("flow.server.Port() = %d, want > 0", flow.server.Port())
		}
	})

	t.Run("random reader error", func(t *testing.T) {
		origReader := rand.Reader
		t.Cleanup(func() {
			rand.Reader = origReader
		})

		rngErr := errors.New("entropy unavailable")
		rand.Reader = errReader{err: rngErr}

		flow, err := InitFlow()
		if flow != nil && flow.server != nil {
			t.Cleanup(func() {
				_ = flow.server.Close()
			})
		}

		if !errors.Is(err, rngErr) {
			t.Errorf("InitFlow() error = %v, want %v", err, rngErr)
		}
		if flow != nil {
			t.Errorf("InitFlow() flow = %+v, want nil", flow)
		}
	})

	t.Run("random reader error does not bind local server", func(t *testing.T) {
		origReader := rand.Reader
		t.Cleanup(func() {
			rand.Reader = origReader
		})

		rngErr := errors.New("entropy unavailable")
		rand.Reader = errReader{err: rngErr}

		bindCalled := false
		flow, err := initFlow(func() (*localServer, error) {
			bindCalled = true
			return bindLocalServer()
		})
		if flow != nil && flow.server != nil {
			t.Cleanup(func() {
				_ = flow.server.Close()
			})
		}

		if !errors.Is(err, rngErr) {
			t.Errorf("initFlow() error = %v, want %v", err, rngErr)
		}
		if flow != nil {
			t.Errorf("initFlow() flow = %+v, want nil", flow)
		}
		if bindCalled {
			t.Error("expected local server not to be bound when state generation fails")
		}
	})
}

func TestFlow_Wait(t *testing.T) {
	tests := []struct {
		name          string
		flowState     string
		callbackState string
		wantToken     string
		wantErr       string
		wantPosts     int
	}{
		{
			name:          "rejects empty flow state and empty callback state",
			flowState:     "",
			callbackState: "",
			wantErr:       "state mismatch",
			wantPosts:     0,
		},
		{
			name:          "rejects mismatched state",
			flowState:     "expected-state",
			callbackState: "wrong-state",
			wantErr:       "state mismatch",
			wantPosts:     0,
		},
		{
			name:          "rejects empty callback state when flow state is non-empty",
			flowState:     "expected-state",
			callbackState: "",
			wantErr:       "state mismatch",
			wantPosts:     0,
		},
		{
			name:          "accepts matching non-empty state",
			flowState:     "expected-state",
			callbackState: "expected-state",
			wantToken:     "ATOKEN",
			wantPosts:     1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := &localServer{
				listener: &fakeListener{
					addr: &net.TCPAddr{Port: 12345},
				},
				resultChan: make(chan CodeResponse, 1),
			}

			flow := Flow{
				server:   server,
				clientID: "CLIENT-ID",
				state:    tt.flowState,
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

			server.resultChan <- CodeResponse{
				Code:  "FORGED-CODE",
				State: tt.callbackState,
			}

			token, err := flow.Wait(context.Background(), client, "https://github.com/access_token", WaitOptions{ClientSecret: "OAUTH-SEKRIT"})

			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("Wait() error = nil, want %q (got token=%+v)", tt.wantErr, token)
				}
				if err.Error() != tt.wantErr {
					t.Errorf("Wait() error = %q, want %q", err.Error(), tt.wantErr)
				}
				if token != nil {
					t.Errorf("Wait() token = %+v, want nil", token)
				}
			} else {
				if err != nil {
					t.Fatalf("Wait() unexpected error: %v", err)
				}
				if token == nil || token.Token != tt.wantToken {
					t.Errorf("Wait() token = %+v, want %q", token, tt.wantToken)
				}
			}

			if len(client.calls) != tt.wantPosts {
				t.Errorf("HTTP POST count = %d, want %d", len(client.calls), tt.wantPosts)
			}
		})
	}
}
