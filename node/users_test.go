package node

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/perfect-panel/ppanel-node/api/panel"
	"github.com/perfect-panel/ppanel-node/common/format"
	"github.com/perfect-panel/ppanel-node/conf"
	"github.com/perfect-panel/ppanel-node/core"
	nowhereadapter "github.com/perfect-panel/ppanel-node/core/protocol/nowhere"
	"github.com/perfect-panel/ppanel-node/limiter"
	"github.com/xtls/xray-core/app/proxyman"
	xraycommon "github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	xray "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestUserSyncRevokesLastUserAndAllowsEmptyStartup(t *testing.T) {
	var empty atomic.Bool
	var aliveUnavailable atomic.Bool
	var deviceLimit atomic.Int64
	deviceLimit.Store(1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/server/alivelist" {
			if aliveUnavailable.Load() {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			fmt.Fprint(w, `{"alive":{}}`)
			return
		}
		if empty.Load() {
			fmt.Fprint(w, `{"code":200,"data":{"users":[]}}`)
			return
		}
		fmt.Fprintf(w, `{"code":200,"data":{"users":[{"id":1,"uuid":"00000000-0000-0000-0000-000000000001","device_limit":%d}]}}`, deviceLimit.Load())
	}))
	defer server.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	protocols := []panel.Protocol{{Type: "vless", Enable: true, Port: port, Transport: "tcp"}}
	config := &panel.ServerConfigResponse{Data: &panel.Data{Protocols: &protocols, PullInterval: 3600, PushInterval: 3600}}
	cfg := conf.New()
	cfg.ApiConfig.ApiHost = server.URL
	xcore := core.New(cfg, panel.NewServerClient(&cfg.ApiConfig))
	if err := xcore.Start(config); err != nil {
		t.Fatal(err)
	}
	defer xcore.Close()
	n, err := New(xcore, cfg, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	c := n.controllers[0]
	manager, err := xcore.GetUserManager(c.tag)
	if err != nil {
		t.Fatal(err)
	}
	if manager.GetUsersCount(context.Background()) != 1 {
		t.Fatal("initial user missing")
	}
	for _, limit := range []int{2, 1, 0, 3} {
		// An unavailable count endpoint must not discard a fetched user list
		// or stop revocations and limit changes from reaching the core.
		aliveUnavailable.Store(true)
		deviceLimit.Store(int64(limit))
		if err := c.userListMonitor(context.Background()); err != nil {
			t.Fatal(err)
		}
		value, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, "00000000-0000-0000-0000-000000000001"))
		if !ok {
			t.Fatal("user disappeared from limiter after device limit update")
		}
		if got := value.(*limiter.UserLimitInfo).DeviceLimit; got != limit {
			t.Errorf("synced device limit = %d, want %d", got, limit)
		}
		if manager.GetUsersCount(context.Background()) != 1 {
			t.Fatal("device limit update changed the number of core users")
		}
	}
	empty.Store(true)
	if err := c.userListMonitor(context.Background()); err != nil {
		t.Fatal(err)
	}
	if manager.GetUsersCount(context.Background()) != 0 {
		t.Fatal("last user was not revoked")
	}
	n.Close()
	aliveUnavailable.Store(false)
	next, err := New(xcore, cfg, config)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if err := next.Start(); err != nil {
		t.Fatalf("empty startup: %v", err)
	}
}

func TestUserSyncRefreshesAliveListDuringConnections(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/server/alivelist" {
			fmt.Fprint(w, `{"alive":{}}`)
			return
		}
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()
	client, err := panel.NewNodeClient(&conf.NodeApiConfig{APIHost: server.URL, NodeType: "vless"})
	if err != nil {
		t.Fatal(err)
	}
	const tag, uuid = "sync-test", "sync-user"
	l := limiter.NewManager().Add(tag, []panel.UserInfo{{Id: 1, Uuid: uuid, DeviceLimit: 1}}, map[int]int{}, "vless")
	c := &Controller{apiClient: client, limiter: l}
	started, done := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		close(started)
		for {
			select {
			case <-done:
				return
			default:
				l.CheckLimit(format.UserTag(tag, uuid), "127.0.0.1", true)
			}
		}
	}()
	defer func() {
		close(done)
		wg.Wait()
	}()
	<-started
	for range 32 {
		if err := c.userListMonitor(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

type panelFeed struct {
	mu           sync.Mutex
	etag         string
	users        []panel.UserInfo
	seenIfNone   []string
	userRequests int
}

func newPanelFeedServer(t *testing.T, initialETag string, initialUsers []panel.UserInfo) (*httptest.Server, *panelFeed) {
	t.Helper()
	feed := &panelFeed{
		etag:  initialETag,
		users: append([]panel.UserInfo(nil), initialUsers...),
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/server/alivelist" {
			fmt.Fprint(w, `{"alive":{}}`)
			return
		}
		feed.mu.Lock()
		inm := r.Header.Get("If-None-Match")
		feed.seenIfNone = append(feed.seenIfNone, inm)
		feed.userRequests++
		etag := feed.etag
		users := append([]panel.UserInfo(nil), feed.users...)
		feed.mu.Unlock()

		if etag != "" && inm == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if etag != "" {
			w.Header().Set("ETag", etag)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 200,
			"data": map[string]any{"users": users},
		})
	}))
	t.Cleanup(server.Close)
	return server, feed
}

func (f *panelFeed) set(etag string, users []panel.UserInfo) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.etag = etag
	f.users = append([]panel.UserInfo(nil), users...)
}

func (f *panelFeed) lastIfNoneMatch() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.seenIfNone) == 0 {
		return ""
	}
	return f.seenIfNone[len(f.seenIfNone)-1]
}

func reserveFreePort(t *testing.T, includeUDP bool) int {
	t.Helper()
	for range 100 {
		tcpListener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := tcpListener.Addr().(*net.TCPAddr).Port
		if includeUDP {
			udpConn, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if err != nil {
				_ = tcpListener.Close()
				continue
			}
			_ = udpConn.Close()
		}
		_ = tcpListener.Close()
		return port
	}
	t.Fatal("failed to reserve free port")
	return 0
}

type faultyBatchUserManager struct {
	mu             sync.Mutex
	users          map[string]*protocol.MemoryUser
	failBatchAdd   error
	failBatchDel   error
	failAddEmail   map[string]error
	failDelEmail   map[string]error
	addEmailCalls  []string
	delEmailCalls  []string
}

func newFaultyBatchUserManager() *faultyBatchUserManager {
	return &faultyBatchUserManager{
		users:        make(map[string]*protocol.MemoryUser),
		failAddEmail: make(map[string]error),
		failDelEmail: make(map[string]error),
	}
}

func (f *faultyBatchUserManager) Network() []xnet.Network { return nil }
func (f *faultyBatchUserManager) Process(context.Context, xnet.Network, stat.Connection, routing.Dispatcher) error {
	return nil
}

func (f *faultyBatchUserManager) AddUsers(_ context.Context, users []*protocol.MemoryUser) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range users {
		f.addEmailCalls = append(f.addEmailCalls, u.Email)
	}
	if f.failBatchAdd != nil {
		return f.failBatchAdd
	}
	for _, u := range users {
		if err := f.failAddEmail[u.Email]; err != nil {
			return err
		}
	}
	for _, u := range users {
		f.users[u.Email] = u
	}
	return nil
}

func (f *faultyBatchUserManager) AddUser(_ context.Context, u *protocol.MemoryUser) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addEmailCalls = append(f.addEmailCalls, u.Email)
	if err := f.failAddEmail[u.Email]; err != nil {
		return err
	}
	f.users[u.Email] = u
	return nil
}

func (f *faultyBatchUserManager) RemoveUsers(_ context.Context, emails []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delEmailCalls = append(f.delEmailCalls, emails...)
	if f.failBatchDel != nil {
		return f.failBatchDel
	}
	for _, e := range emails {
		if err := f.failDelEmail[e]; err != nil {
			return err
		}
	}
	for _, e := range emails {
		delete(f.users, e)
	}
	return nil
}

func (f *faultyBatchUserManager) RemoveUser(_ context.Context, email string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delEmailCalls = append(f.delEmailCalls, email)
	if err := f.failDelEmail[email]; err != nil {
		return err
	}
	if _, ok := f.users[email]; !ok {
		return errors.New("User " + email + " not found.")
	}
	delete(f.users, email)
	return nil
}

func (f *faultyBatchUserManager) GetUser(_ context.Context, email string) *protocol.MemoryUser {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.users[email]
}

func (f *faultyBatchUserManager) GetUsers(_ context.Context) []*protocol.MemoryUser {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*protocol.MemoryUser, 0, len(f.users))
	for _, u := range f.users {
		out = append(out, u)
	}
	return out
}

func (f *faultyBatchUserManager) GetUsersCount(_ context.Context) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return int64(len(f.users))
}

func (f *faultyBatchUserManager) resetCalls() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addEmailCalls = nil
	f.delEmailCalls = nil
}

func (f *faultyBatchUserManager) clearFaults() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failBatchAdd = nil
	f.failBatchDel = nil
	clear(f.failAddEmail)
	clear(f.failDelEmail)
}

var (
	registerNodeFaultyOnce sync.Once
	nodeFaultyManagersMu   sync.Mutex
	nodeFaultyManagers     = map[string]*faultyBatchUserManager{}
)

func newFaultyInboundConfig(t *testing.T, tag string, manager *faultyBatchUserManager) *xray.InboundHandlerConfig {
	t.Helper()
	registerNodeFaultyOnce.Do(func() {
		xraycommon.Must(xraycommon.RegisterConfig((*wrapperspb.StringValue)(nil), func(_ context.Context, cfg interface{}) (interface{}, error) {
			key := cfg.(*wrapperspb.StringValue).GetValue()
			nodeFaultyManagersMu.Lock()
			m := nodeFaultyManagers[key]
			nodeFaultyManagersMu.Unlock()
			if m == nil {
				return nil, errors.New("missing faulty manager: " + key)
			}
			return m, nil
		}))
	})
	key := t.Name() + "|" + tag
	nodeFaultyManagersMu.Lock()
	nodeFaultyManagers[key] = manager
	nodeFaultyManagersMu.Unlock()
	t.Cleanup(func() {
		nodeFaultyManagersMu.Lock()
		delete(nodeFaultyManagers, key)
		nodeFaultyManagersMu.Unlock()
	})
	return &xray.InboundHandlerConfig{
		Tag:              tag,
		ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{}),
		ProxySettings:    serial.ToTypedMessage(wrapperspb.String(key)),
	}
}

func writeTestSelfSignedCert(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "server.cer")
	keyFile := filepath.Join(dir, "server.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func TestUserSyncSkipsBadCredentialsAndRemovesIdempotently(t *testing.T) {
	uBad1 := panel.UserInfo{Id: 10, Uuid: "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz", DeviceLimit: 2}
	uGood1 := panel.UserInfo{Id: 20, Uuid: "00000000-0000-0000-0000-000000000020", DeviceLimit: 3}
	uBad2 := panel.UserInfo{Id: 30, Uuid: "invalid-vless-uuid-exceeding-36-characters", DeviceLimit: 2}
	uGood2 := panel.UserInfo{Id: 40, Uuid: "00000000-0000-0000-0000-000000000040", DeviceLimit: 4}
	uBad3 := panel.UserInfo{Id: 50, Uuid: "yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy"}
	uGood3 := panel.UserInfo{Id: 60, Uuid: "00000000-0000-0000-0000-000000000060", DeviceLimit: 5}

	server, feed := newPanelFeedServer(t, "v1", []panel.UserInfo{uBad1, uGood1, uBad2, uGood2})
	port := reserveFreePort(t, false)
	protocols := []panel.Protocol{{Type: "vless", Enable: true, Port: port, Transport: "tcp"}}
	config := &panel.ServerConfigResponse{Data: &panel.Data{Protocols: &protocols, PullInterval: 3600, PushInterval: 3600}}
	cfg := conf.New()
	cfg.LogConfig.Level = "error"
	cfg.ApiConfig.ApiHost = server.URL
	xcore := core.New(cfg, panel.NewServerClient(&cfg.ApiConfig))
	if err := xcore.Start(config); err != nil {
		t.Fatal(err)
	}
	defer xcore.Close()

	n, err := New(xcore, cfg, config)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if err := n.Start(); err != nil {
		t.Fatalf("cold start with bad credentials failed: %v", err)
	}

	c := n.controllers[0]
	man, err := xcore.GetUserManager(c.tag)
	if err != nil {
		t.Fatal(err)
	}
	if got := man.GetUsersCount(context.Background()); got != 2 {
		t.Fatalf("core users = %d, want 2", got)
	}
	if _, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, uBad1.Uuid)); ok {
		t.Fatal("bad credential user entered limiter")
	}
	if _, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, uBad2.Uuid)); ok {
		t.Fatal("second bad credential user entered limiter")
	}
	if v, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, uGood1.Uuid)); !ok || v.(*limiter.UserLimitInfo).UID != 20 || v.(*limiter.UserLimitInfo).DeviceLimit != 3 {
		t.Fatalf("uGood1 limiter entry = %+v (ok=%v), want UID=20 DeviceLimit=3", v, ok)
	}
	if v, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, uGood2.Uuid)); !ok || v.(*limiter.UserLimitInfo).UID != 40 || v.(*limiter.UserLimitInfo).DeviceLimit != 4 {
		t.Fatalf("uGood2 limiter entry = %+v (ok=%v), want UID=40 DeviceLimit=4", v, ok)
	}
	if len(c.userList) != 4 {
		t.Fatalf("known userList len = %d, want 4 (Succeeded U BadCredentials)", len(c.userList))
	}

	// Permanent bad credentials must NOT reset ETag.
	if err := c.userListMonitor(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := feed.lastIfNoneMatch(); got != "v1" {
		t.Fatalf("If-None-Match after bad-credential cold start = %q, want %q", got, "v1")
	}

	// Incremental sync with another bad credential + valid user preserves ETag and index alignment.
	feed.set("v2", []panel.UserInfo{uBad1, uGood1, uBad2, uGood2, uBad3, uGood3})
	if err := c.userListMonitor(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := man.GetUsersCount(context.Background()); got != 3 {
		t.Fatalf("core users after incremental add = %d, want 3", got)
	}
	if _, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, uBad3.Uuid)); ok {
		t.Fatal("incremental bad credential entered limiter")
	}
	if v, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, uGood3.Uuid)); !ok || v.(*limiter.UserLimitInfo).UID != 60 {
		t.Fatalf("uGood3 limiter entry = %+v (ok=%v), want UID=60", v, ok)
	}
	if err := c.userListMonitor(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := feed.lastIfNoneMatch(); got != "v2" {
		t.Fatalf("If-None-Match after incremental bad cred = %q, want %q", got, "v2")
	}

	// Subsequent removal of bad-credential users (alongside a valid user) must be idempotent and preserve ETag.
	feed.set("v3", []panel.UserInfo{uGood2, uGood3})
	if err := c.userListMonitor(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := man.GetUsersCount(context.Background()); got != 2 {
		t.Fatalf("core users after idempotent removal = %d, want 2", got)
	}
	if len(c.userList) != 2 {
		t.Fatalf("c.userList len after removing bad creds = %d, want 2", len(c.userList))
	}
	if _, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, uGood1.Uuid)); ok {
		t.Fatal("revoked valid user still in limiter")
	}
	if err := c.userListMonitor(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := feed.lastIfNoneMatch(); got != "v3" {
		t.Fatalf("If-None-Match after idempotent delete = %q, want %q", got, "v3")
	}
}

func TestUserSyncNowhereSkipsInvalidIDAndBadKey(t *testing.T) {
	uZeroID := panel.UserInfo{Id: 0, Uuid: "00000000000000000000000000000001"}
	uNegID := panel.UserInfo{Id: -5, Uuid: "00000000000000000000000000000002"}
	uBadKey := panel.UserInfo{Id: 101, Uuid: "not-a-valid-nowhere-key"}
	uValid := panel.UserInfo{Id: 102, Uuid: "00000000000000000000000000000102", DeviceLimit: 2}

	server, feed := newPanelFeedServer(t, "nw-1", []panel.UserInfo{uZeroID, uNegID, uBadKey, uValid})
	certFile, keyFile := writeTestSelfSignedCert(t)

	cfg := conf.New()
	cfg.LogConfig.Level = "error"
	cfg.ApiConfig.ApiHost = server.URL
	xcore := core.New(cfg, panel.NewServerClient(&cfg.ApiConfig))
	if err := xcore.Start(&panel.ServerConfigResponse{Data: &panel.Data{Protocols: &[]panel.Protocol{}, PullInterval: 3600}}); err != nil {
		t.Fatal(err)
	}
	defer xcore.Close()

	client, err := panel.NewNodeClient(&conf.NodeApiConfig{APIHost: server.URL, NodeType: "nowhere", NodeID: 1})
	if err != nil {
		t.Fatal(err)
	}
	info := &panel.NodeInfo{
		Id:           1,
		Type:         "nowhere",
		PullInterval: 3600,
		PushInterval: 3600,
		Protocol:     &panel.Protocol{Type: "nowhere", Enable: true, Version: 3, Network: "mix", Security: "tls", SNI: "localhost", CertMode: "file"},
	}
	c := NewController(xcore, client, info)
	defer c.Close()
	c.tag = c.buildNodeTag(info)
	c.userList, err = c.apiClient.GetUserList(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c.aliveMap, err = c.apiClient.GetUserAlive(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c.inboundConfig = &xray.InboundHandlerConfig{
		Tag:              c.tag,
		ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{Listen: xnet.NewIPOrDomain(xnet.LocalHostIP)}),
		ProxySettings: serial.ToTypedMessage(&nowhereadapter.Config{
			Listen:          "127.0.0.1:0",
			Network:         nowhereadapter.NetworkMixed,
			CertificateFile: certFile,
			KeyFile:         keyFile,
			Alpn:            nowhereadapter.ALPN,
		}),
	}
	c.prepared = true

	if err := c.Start(); err != nil {
		t.Fatalf("nowhere cold start failed: %v", err)
	}
	man, err := xcore.GetUserManager(c.tag)
	if err != nil {
		t.Fatal(err)
	}
	if got := man.GetUsersCount(context.Background()); got != 1 {
		t.Fatalf("nowhere core users = %d, want 1", got)
	}
	if _, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, uZeroID.Uuid)); ok {
		t.Fatal("nowhere Id<=0 user entered limiter")
	}
	if _, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, uBadKey.Uuid)); ok {
		t.Fatal("nowhere bad key user entered limiter")
	}
	if v, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, uValid.Uuid)); !ok || v.(*limiter.UserLimitInfo).UID != 102 {
		t.Fatalf("nowhere valid user limiter entry = %+v (ok=%v), want UID=102", v, ok)
	}
	if len(c.userList) != 4 {
		t.Fatalf("nowhere c.userList len = %d, want 4", len(c.userList))
	}

	// ETag must remain intact (no transient error).
	if err := c.userListMonitor(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := feed.lastIfNoneMatch(); got != "nw-1" {
		t.Fatalf("If-None-Match = %q, want %q", got, "nw-1")
	}

	// Removing previously skipped bad-credential users must succeed idempotently.
	feed.set("nw-2", []panel.UserInfo{uValid})
	if err := c.userListMonitor(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := man.GetUsersCount(context.Background()); got != 1 {
		t.Fatalf("nowhere core users after bad removal = %d, want 1", got)
	}
	if len(c.userList) != 1 || c.userList[0].Id != 102 {
		t.Fatalf("nowhere c.userList = %+v, want only uValid", c.userList)
	}
	if err := c.userListMonitor(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := feed.lastIfNoneMatch(); got != "nw-2" {
		t.Fatalf("If-None-Match after bad removal = %q, want %q", got, "nw-2")
	}
}

func TestUserSyncSS2022ShortUUIDDoesNotPanic(t *testing.T) {
	tests := []struct {
		name      string
		cipher    string
		serverKey string
		wantCount int64
	}{
		{
			name:      "aes-128-gcm",
			cipher:    "2022-blake3-aes-128-gcm",
			serverKey: strings.Repeat("s", 16),
			wantCount: 2,
		},
		{
			name:      "aes-256-gcm",
			cipher:    "2022-blake3-aes-256-gcm",
			serverKey: strings.Repeat("s", 32),
			wantCount: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			uTooShort := panel.UserInfo{Id: 1, Uuid: "short"}
			u16Bytes := panel.UserInfo{Id: 2, Uuid: "0123456789abcdef", DeviceLimit: 2}
			uFull := panel.UserInfo{Id: 3, Uuid: "00000000-0000-0000-0000-000000000003", DeviceLimit: 3}

			server, feed := newPanelFeedServer(t, "ss-1", []panel.UserInfo{uTooShort, u16Bytes, uFull})
			port := reserveFreePort(t, true)
			protocols := []panel.Protocol{{
				Type:      "shadowsocks",
				Enable:    true,
				Port:      port,
				Transport: "tcp",
				Cipher:    tc.cipher,
				ServerKey: tc.serverKey,
			}}
			config := &panel.ServerConfigResponse{Data: &panel.Data{Protocols: &protocols, PullInterval: 3600, PushInterval: 3600}}
			cfg := conf.New()
			cfg.LogConfig.Level = "error"
			cfg.ApiConfig.ApiHost = server.URL
			xcore := core.New(cfg, panel.NewServerClient(&cfg.ApiConfig))
			if err := xcore.Start(config); err != nil {
				t.Fatal(err)
			}
			defer xcore.Close()

			n, err := New(xcore, cfg, config)
			if err != nil {
				t.Fatal(err)
			}
			defer n.Close()
			if err := n.Start(); err != nil {
				t.Fatalf("SS-2022 cold start failed: %v", err)
			}
			c := n.controllers[0]
			man, err := xcore.GetUserManager(c.tag)
			if err != nil {
				t.Fatal(err)
			}
			// SS-2022 multi-user inbound seeds 1 anonymous placeholder user on startup.
			if got := man.GetUsersCount(context.Background()); got != tc.wantCount+1 {
				t.Fatalf("core users = %d, want %d (+1 placeholder)", got, tc.wantCount+1)
			}
			if man.GetUser(context.Background(), format.UserTag(c.tag, uTooShort.Uuid)) != nil {
				t.Fatal("short UUID user should not exist in core")
			}
			if man.GetUser(context.Background(), format.UserTag(c.tag, uFull.Uuid)) == nil {
				t.Fatal("valid SS-2022 user missing from core")
			}
			if _, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, uTooShort.Uuid)); ok {
				t.Fatal("short UUID user entered limiter")
			}
			if len(c.userList) != 3 {
				t.Fatalf("c.userList len = %d, want 3", len(c.userList))
			}

			// ETag preserved; removing short UUID users succeeds idempotently.
			if err := c.userListMonitor(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := feed.lastIfNoneMatch(); got != "ss-1" {
				t.Fatalf("If-None-Match = %q, want %q", got, "ss-1")
			}
			feed.set("ss-2", []panel.UserInfo{uFull})
			if err := c.userListMonitor(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := man.GetUsersCount(context.Background()); got != 2 {
				t.Fatalf("core users after removing short UUIDs = %d, want 2 (uFull + placeholder)", got)
			}
			if len(c.userList) != 1 || c.userList[0].Id != 3 {
				t.Fatalf("c.userList = %+v, want only uFull", c.userList)
			}
		})
	}
}

func TestUserSyncColdStartPartialTransientFailureResetsETag(t *testing.T) {
	u1 := panel.UserInfo{Id: 1, Uuid: "00000000-0000-0000-0000-000000000001", DeviceLimit: 1}
	u2 := panel.UserInfo{Id: 2, Uuid: "00000000-0000-0000-0000-000000000002", DeviceLimit: 2}
	u3 := panel.UserInfo{Id: 3, Uuid: "00000000-0000-0000-0000-000000000003", DeviceLimit: 3}
	uBad := panel.UserInfo{Id: 4, Uuid: "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz"}

	server, feed := newPanelFeedServer(t, "cold-1", []panel.UserInfo{u1, u2, u3, uBad})
	cfg := conf.New()
	cfg.LogConfig.Level = "error"
	cfg.ApiConfig.ApiHost = server.URL
	xcore := core.New(cfg, panel.NewServerClient(&cfg.ApiConfig))
	if err := xcore.Start(&panel.ServerConfigResponse{Data: &panel.Data{Protocols: &[]panel.Protocol{}, PullInterval: 3600}}); err != nil {
		t.Fatal(err)
	}
	defer xcore.Close()

	client, err := panel.NewNodeClient(&conf.NodeApiConfig{APIHost: server.URL, NodeType: "vless", NodeID: 1})
	if err != nil {
		t.Fatal(err)
	}
	info := &panel.NodeInfo{
		Id:           1,
		Type:         "vless",
		PullInterval: 3600,
		PushInterval: 3600,
		Protocol:     &panel.Protocol{Type: "vless", Enable: true, Port: reserveFreePort(t, false), Transport: "tcp"},
	}
	c := NewController(xcore, client, info)
	defer c.Close()
	if err := c.Prepare(); err != nil {
		t.Fatal(err)
	}

	faulty := newFaultyBatchUserManager()
	faulty.failBatchAdd = errors.New("batch add transient failure")
	faulty.failAddEmail[format.UserTag(c.tag, u2.Uuid)] = errors.New("transient add failure for u2")
	c.inboundConfig = newFaultyInboundConfig(t, c.tag, faulty)

	if err := c.Start(); err != nil {
		t.Fatalf("cold start must not block on transient user add error: %v", err)
	}

	if got := faulty.GetUsersCount(context.Background()); got != 2 {
		t.Fatalf("core users after partial cold start = %d, want 2 (u1, u3)", got)
	}
	if _, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, u1.Uuid)); !ok {
		t.Fatal("u1 missing from limiter")
	}
	if _, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, u2.Uuid)); ok {
		t.Fatal("transiently failed u2 must not enter limiter")
	}
	if _, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, u3.Uuid)); !ok {
		t.Fatal("u3 missing from limiter")
	}
	if _, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, uBad.Uuid)); ok {
		t.Fatal("bad credential user must not enter limiter")
	}
	if len(c.userList) != 3 {
		t.Fatalf("c.userList len = %d, want 3 (u1, u3, uBad)", len(c.userList))
	}

	// Clear transient fault: next poll MUST have empty If-None-Match (ETag was reset) and recover u2.
	faulty.clearFaults()
	if err := c.userListMonitor(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := feed.lastIfNoneMatch(); got != "" {
		t.Fatalf("If-None-Match after transient cold-start error = %q, want empty", got)
	}
	if got := faulty.GetUsersCount(context.Background()); got != 3 {
		t.Fatalf("core users after recovery = %d, want 3", got)
	}
	if v, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, u2.Uuid)); !ok || v.(*limiter.UserLimitInfo).DeviceLimit != 2 {
		t.Fatalf("recovered u2 limiter entry = %+v (ok=%v)", v, ok)
	}

	// Once recovered, ETag is stable again.
	if err := c.userListMonitor(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := feed.lastIfNoneMatch(); got != "cold-1" {
		t.Fatalf("If-None-Match after recovery = %q, want %q", got, "cold-1")
	}
}

func TestUserSyncIncrementalPartialFailuresAndSameRoundDedup(t *testing.T) {
	u1Old := panel.UserInfo{Id: 1, Uuid: "00000000-0000-0000-0000-000000000001", DeviceLimit: 1}
	u1New := panel.UserInfo{Id: 1, Uuid: "00000000-0000-0000-0000-000000000001", DeviceLimit: 5}
	u2 := panel.UserInfo{Id: 2, Uuid: "00000000-0000-0000-0000-000000000002", DeviceLimit: 1}
	u3 := panel.UserInfo{Id: 3, Uuid: "00000000-0000-0000-0000-000000000003", DeviceLimit: 1}
	u4 := panel.UserInfo{Id: 4, Uuid: "00000000-0000-0000-0000-000000000004", DeviceLimit: 2}
	u5 := panel.UserInfo{Id: 5, Uuid: "00000000-0000-0000-0000-000000000005", DeviceLimit: 2}
	uBad := panel.UserInfo{Id: 6, Uuid: "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz"}

	server, feed := newPanelFeedServer(t, "inc-1", []panel.UserInfo{u1Old, u2, u3})
	cfg := conf.New()
	cfg.LogConfig.Level = "error"
	cfg.ApiConfig.ApiHost = server.URL
	xcore := core.New(cfg, panel.NewServerClient(&cfg.ApiConfig))
	if err := xcore.Start(&panel.ServerConfigResponse{Data: &panel.Data{Protocols: &[]panel.Protocol{}, PullInterval: 3600}}); err != nil {
		t.Fatal(err)
	}
	defer xcore.Close()

	client, err := panel.NewNodeClient(&conf.NodeApiConfig{APIHost: server.URL, NodeType: "vless", NodeID: 1})
	if err != nil {
		t.Fatal(err)
	}
	info := &panel.NodeInfo{
		Id:           1,
		Type:         "vless",
		PullInterval: 3600,
		PushInterval: 3600,
		Protocol:     &panel.Protocol{Type: "vless", Enable: true, Port: reserveFreePort(t, false), Transport: "tcp"},
	}
	c := NewController(xcore, client, info)
	defer c.Close()
	if err := c.Prepare(); err != nil {
		t.Fatal(err)
	}
	faulty := newFaultyBatchUserManager()
	c.inboundConfig = newFaultyInboundConfig(t, c.tag, faulty)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}

	// Round 2: u1 limit changes (delete u1Old + add u1New), u2 deleted, u4 & u5 & uBad added.
	// Inject: u1Old delete fails transiently, u2 delete succeeds; u4 add succeeds, u5 add fails transiently.
	faulty.resetCalls()
	faulty.failBatchDel = errors.New("batch del transient failure")
	faulty.failDelEmail[format.UserTag(c.tag, u1Old.Uuid)] = errors.New("transient del failure for u1")
	faulty.failBatchAdd = errors.New("batch add transient failure")
	faulty.failAddEmail[format.UserTag(c.tag, u5.Uuid)] = errors.New("transient add failure for u5")

	feed.set("inc-2", []panel.UserInfo{u1New, u3, u4, u5, uBad})
	if err := c.userListMonitor(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Verify u1New was excluded from same-round AddUsers because u1Old failed to delete.
	u1Email := format.UserTag(c.tag, u1New.Uuid)
	faulty.mu.Lock()
	for _, email := range faulty.addEmailCalls {
		if email == u1Email {
			faulty.mu.Unlock()
			t.Fatal("failed-delete user ID 1 was re-added in the same round")
		}
	}
	faulty.mu.Unlock()

	// Verify partial state: core has u1, u3, u4; u2 removed; u5 not added.
	if got := faulty.GetUsersCount(context.Background()); got != 3 {
		t.Fatalf("core users after partial incremental round = %d, want 3 (u1, u3, u4)", got)
	}
	if faulty.GetUser(context.Background(), format.UserTag(c.tag, u2.Uuid)) != nil {
		t.Fatal("u2 should have been removed from core")
	}
	if faulty.GetUser(context.Background(), format.UserTag(c.tag, u4.Uuid)) == nil {
		t.Fatal("u4 should have been added to core")
	}
	if faulty.GetUser(context.Background(), format.UserTag(c.tag, u5.Uuid)) != nil {
		t.Fatal("u5 should not be in core")
	}

	// Verify limiter matches exact succeeded subset.
	if v, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, u1Old.Uuid)); !ok || v.(*limiter.UserLimitInfo).DeviceLimit != 1 {
		t.Fatalf("u1 limiter should retain old DeviceLimit=1, got %+v (ok=%v)", v, ok)
	}
	if _, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, u2.Uuid)); ok {
		t.Fatal("u2 should be removed from limiter")
	}
	if v, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, u4.Uuid)); !ok || v.(*limiter.UserLimitInfo).DeviceLimit != 2 {
		t.Fatalf("u4 limiter = %+v (ok=%v), want DeviceLimit=2", v, ok)
	}
	if _, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, u5.Uuid)); ok {
		t.Fatal("u5 should not be in limiter")
	}
	if _, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, uBad.Uuid)); ok {
		t.Fatal("uBad should not be in limiter")
	}

	// Round 3: clear transient faults -> ETag was reset so panel sends inc-2 again; u1 updates to DeviceLimit=5 and u5 is added.
	faulty.clearFaults()
	if err := c.userListMonitor(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := feed.lastIfNoneMatch(); got != "" {
		t.Fatalf("If-None-Match after partial incremental failures = %q, want empty", got)
	}
	if got := faulty.GetUsersCount(context.Background()); got != 4 {
		t.Fatalf("core users after recovery = %d, want 4 (u1, u3, u4, u5)", got)
	}
	if v, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, u1New.Uuid)); !ok || v.(*limiter.UserLimitInfo).DeviceLimit != 5 {
		t.Fatalf("u1 limiter after recovery = %+v (ok=%v), want DeviceLimit=5", v, ok)
	}
	if v, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, u5.Uuid)); !ok || v.(*limiter.UserLimitInfo).DeviceLimit != 2 {
		t.Fatalf("u5 limiter after recovery = %+v (ok=%v), want DeviceLimit=2", v, ok)
	}

	// Round 4: steady state preserves ETag.
	if err := c.userListMonitor(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := feed.lastIfNoneMatch(); got != "inc-2" {
		t.Fatalf("If-None-Match in steady state = %q, want %q", got, "inc-2")
	}
}
