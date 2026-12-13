package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/oklog/run"
	"github.com/owenthereal/upterm/host/api"
	"github.com/owenthereal/upterm/routing"
	"github.com/owenthereal/upterm/upterm"
	"github.com/owenthereal/upterm/ws"
	"log/slog"
)

type webSocketProxy struct {
	usage          *usageMetrics
	ConnDialer     connDialer
	SessionManager *SessionManager
	Logger         *slog.Logger
	// deny is the sources refused at the upgrade.
	deny sourceDeny

	srv *http.Server
	mux sync.Mutex
	// stopped records a Shutdown that arrived before Serve; see sshd.stopped.
	stopped bool
}

func webHandler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
			return
		case strings.HasPrefix(r.URL.Path, "/getting-started"):
			w.Header().Add("Content-Type", "text/plain")
			// TODO: better getting-started guide
			data := `1. Install the upterm CLI by following https://github.com/owenthereal/upterm#installation.
2. On your machine, host a session with "upterm host --server wss://%s -- YOUR_COMMAND". More details in https://github.com/owenthereal/upterm#quick-start.
3. Your pair(s) join the session with "upterm join wss://TOKEN@%s", which rejoins on its own if the connection drops.
4. Or with ssh: "ssh -o ProxyCommand='upterm proxy wss://TOKEN@%s' TOKEN@%s".
`
			_, _ = fmt.Fprintf(w, data, r.Host, r.Host, r.Host, sshAddress(r.Host))
			return
		default:
			h.ServeHTTP(w, r)
		}
	})
}

// sshAddress is the host:port the page tells ssh to dial. A Host header already
// carries the port when the relay isn't on the default one, so appending 443 to
// it would name a port twice; only a header without one gets 443.
func sshAddress(hostHeader string) string {
	host, port, err := net.SplitHostPort(hostHeader)
	if err != nil {
		// No port, so the header is a bare name or a bracketed IPv6 literal.
		host, port = strings.Trim(hostHeader, "[]"), ""
	}
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(host, port)
}

func (s *webSocketProxy) Serve(ln net.Listener) error {
	s.mux.Lock()
	if s.stopped {
		s.mux.Unlock()
		_ = ln.Close()
		return http.ErrServerClosed
	}
	s.srv = &http.Server{
		Handler: webHandler(&wsHandler{
			usage:          s.usage,
			ConnDialer:     s.ConnDialer,
			SessionManager: s.SessionManager,
			Logger:         s.Logger,
			deny:           s.deny,
		}),
	}
	s.mux.Unlock()

	return s.srv.Serve(ln)
}

func (s *webSocketProxy) Shutdown() error {
	s.mux.Lock()
	defer s.mux.Unlock()

	s.stopped = true

	if s.srv != nil {
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(serverShutDownDeadline))
		defer cancel()

		// http.Server owns wsln outright -- Server.Shutdown no longer closes it --
		// so Shutdown closes it exactly once and a close error here is a real one.
		return s.srv.Shutdown(ctx)
	}

	return nil
}

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

type wsHandler struct {
	usage          *usageMetrics
	ConnDialer     connDialer
	SessionManager *SessionManager
	Logger         *slog.Logger
	deny           sourceDeny
}

// ServeHTTP checks the following header:
// * Authorization
// * Upterm-Client-Version
func (h *wsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var leg *usageLeg
	if websocket.IsWebSocketUpgrade(r) {
		leg = h.usage.beginLeg("websocket", "public", time.Now())
		defer func() { leg.finish("", time.Now()) }()
	}

	// A denied source is told only that it is forbidden.
	if h.deny.denied(r.RemoteAddr) {
		leg.outcome("accept", "refused")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	clientVersion := r.Header.Get(upterm.HeaderUptermClientVersion)
	if clientVersion == "" {
		leg.outcome("accept", "header")
		h.httpError(w, fmt.Errorf("missing upterm client version"))
		return
	}

	user, pass, ok := r.BasicAuth()
	if !ok {
		leg.outcome("accept", "header")
		h.httpError(w, fmt.Errorf("basic auth failed"))
		return
	}

	sshUser := user
	if h.SessionManager.GetRoutingMode() == routing.ModeEmbedded {
		sshUser = user + ":" + pass
	}

	leg.stage("upgrade")
	wsc, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		leg.outcome("upgrade", "error")
		h.httpError(w, fmt.Errorf("ws upgrade failed"))
		return
	}
	wsconn := leg.wrap(ws.WrapWSConn(wsc))
	leg.stage("upstream")
	recovered := false
	defer func() {
		_ = wsconn.Close()
	}()

	// Determine connection type and decode identifier using SessionManager
	var id *api.Identifier
	if string(clientVersion) == upterm.HostSSHClientVersion {
		// HOST connection: sshUser is the session ID
		id = &api.Identifier{
			Id:   sshUser,
			Type: api.Identifier_HOST,
		}
	} else {
		// CLIENT connection: decode the SSH user using SessionManager
		sessionID, nodeAddr, err := h.SessionManager.ResolveSSHUser(sshUser)
		if err != nil {
			err = fmt.Errorf("error resolving SSH user %s: %w", sshUser, err)
			// Fronting the SSH proxy, hand over a guest this can't place. A
			// banner saying why reaches the guest's ssh client, which a
			// WebSocket close frame doesn't. In embedded mode a resolve failure
			// is a decode failure, which the SSH proxy refuses without one. It
			// decodes the user itself, so sshUser only stands in for the
			// session ID, in logs.
			if id = h.sshProxyHandOff(sshUser); id == nil {
				leg.outcome("upstream", "resolution")
				h.wsError(wsc, err, "error resolving SSH user")
				return
			}
			recovered = true
			// A session that isn't stored, or a user that names none, is the
			// guest's to put right, and the SSH proxy tells it how, so it is a
			// warning. A store that couldn't answer is an error.
			level := slog.LevelWarn
			var lookup *lookupError
			var missing *ErrSessionNotFound
			if errors.As(err, &lookup) && !errors.As(err, &missing) {
				level = slog.LevelError
			}
			h.Logger.Log(r.Context(), level, "error resolving SSH user", "error", err)
		} else {
			id = &api.Identifier{
				Id:       sessionID,
				NodeAddr: nodeAddr,
				Type:     api.Identifier_CLIENT,
			}
		}
	}

	conn, err := h.ConnDialer.Dial(id)
	// In Consul mode a guest's node comes from a cache the store's watch keeps,
	// which can trail its host's reconnect to another node. Fronting the SSH
	// proxy, hand over a guest whose node won't take the dial: the SSH proxy's
	// front door makes the attempt itself, and if that fails, refreshes a
	// route that can move, one whose host proved its key. A legacy session's
	// route can't, and its hand-off buys only a second dial and a generic SSH
	// rejection, which still keeps the dial error out of the close frame. An
	// embedded-mode guest's node is its user's own choice, and there is
	// nothing to refresh it from. The refused dial is a warning: the hand-off
	// usually recovers it, and a guest it doesn't is logged as an error below.
	if err != nil && id.Type == api.Identifier_CLIENT && id.NodeAddr != "" &&
		h.SessionManager.GetRoutingMode() == routing.ModeConsul {
		if handOff := h.sshProxyHandOff(id.Id); handOff != nil {
			h.Logger.Warn("error dialing the session's node", "error", err, "node", id.NodeAddr)
			conn, err = h.ConnDialer.Dial(handOff)
			recovered = err == nil
		}
	}
	if err != nil {
		leg.outcome("upstream", "dial")
		h.wsError(wsc, err, "error dialing")
		return
	}

	leg.stage("forward")
	if recovered {
		leg.outcome("forward", "recovered")
	}
	var o sync.Once
	cl := func() {
		_ = wsconn.Close()
		_ = conn.Close()
	}

	var g run.Group
	{
		g.Add(func() error {
			_, err := io.Copy(wsconn, conn)
			return err
		}, func(err error) {
			o.Do(cl)
		})
	}
	{
		g.Add(func() error {
			_, err := io.Copy(conn, webSocketReader{wsconn})
			return err
		}, func(err error) {
			o.Do(cl)
		})
	}

	if err := g.Run(); err != nil {
		// A host or guest leaving ends its WebSocket, and upterm's clients end
		// it by closing the connection without a close frame, which reads as an
		// abnormal closure. Either way the pipe has ended, not failed, and
		// there is no one left to send a close frame to.
		var closed *websocket.CloseError
		if errors.As(err, &closed) {
			h.Logger.Debug("websocket closed", "error", err)
			return
		}
		leg.outcome("forward", "error")
		h.wsError(wsc, err, "error piping")
	}
}

// A reset while reading the WebSocket ends the client's stream. Handle it
// before io.Copy can wrap it in the node's ReadFrom error, so a reset from
// the node itself still reaches wsError.
type webSocketReader struct{ io.Reader }

func (r webSocketReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err != nil && isConnectionReset(err) {
		return n, io.EOF
	}
	return n, err
}

// sshProxyHandOff is the identifier that sends a guest of sessionID to this
// node's SSH proxy, which authorizes the guest's user itself, or nil when the
// handler doesn't front one.
func (h *wsHandler) sshProxyHandOff(sessionID string) *api.Identifier {
	if _, ok := h.ConnDialer.(sshProxyDialer); !ok {
		return nil
	}
	return &api.Identifier{Id: sessionID, Type: api.Identifier_CLIENT}
}

// httpError turns away a request the handler won't upgrade. That is the
// sender's to put right, and every upterm client sends what the handler
// checks, so it is a warning: what gets here is mostly browsers and scanners.
func (h *wsHandler) httpError(w http.ResponseWriter, err error) {
	h.Logger.Warn("http error", "error", err)
	w.WriteHeader(400)
	_, _ = w.Write([]byte(err.Error()))
}

func (h *wsHandler) wsError(ws *websocket.Conn, err error, msg string) {
	h.Logger.Error(msg, "error", err)
	_ = ws.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseInternalServerErr, err.Error()))
}
