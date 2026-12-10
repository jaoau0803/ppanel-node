package core

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/perfect-panel/ppanel-node/api/panel"
	"github.com/perfect-panel/ppanel-node/common/format"
	"github.com/perfect-panel/ppanel-node/conf"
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

type fakeCoreUserManager struct {
	mu            sync.Mutex
	users         map[string]*protocol.MemoryUser
	failBatchAdd  error
	failBatchDel  error
	failAddEmail  map[string]error
	failDelEmail  map[string]error
	addBatchCalls int
	delBatchCalls int
}

func newFakeCoreUserManager() *fakeCoreUserManager {
	return &fakeCoreUserManager{
		users:        make(map[string]*protocol.MemoryUser),
		failAddEmail: make(map[string]error),
		failDelEmail: make(map[string]error),
	}
}

func (f *fakeCoreUserManager) Network() []xnet.Network { return nil }
func (f *fakeCoreUserManager) Process(context.Context, xnet.Network, stat.Connection, routing.Dispatcher) error {
	return nil
}

func (f *fakeCoreUserManager) AddUsers(_ context.Context, users []*protocol.MemoryUser) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addBatchCalls++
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

func (f *fakeCoreUserManager) AddUser(_ context.Context, u *protocol.MemoryUser) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failAddEmail[u.Email]; err != nil {
		return err
	}
	f.users[u.Email] = u
	return nil
}

func (f *fakeCoreUserManager) RemoveUsers(_ context.Context, emails []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delBatchCalls++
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

func (f *fakeCoreUserManager) RemoveUser(_ context.Context, email string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failDelEmail[email]; err != nil {
		return err
	}
	if _, ok := f.users[email]; !ok {
		return errors.New("User " + email + " not found.")
	}
	delete(f.users, email)
	return nil
}

func (f *fakeCoreUserManager) GetUser(_ context.Context, email string) *protocol.MemoryUser {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.users[email]
}

func (f *fakeCoreUserManager) GetUsers(_ context.Context) []*protocol.MemoryUser {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*protocol.MemoryUser, 0, len(f.users))
	for _, u := range f.users {
		out = append(out, u)
	}
	return out
}

func (f *fakeCoreUserManager) GetUsersCount(_ context.Context) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return int64(len(f.users))
}

var (
	registerFakeCoreOnce sync.Once
	fakeCoreManagersMu   sync.Mutex
	fakeCoreManagers     = map[string]*fakeCoreUserManager{}
)

func attachFakeCoreInbound(t *testing.T, c *XrayCore, tag string, manager *fakeCoreUserManager) {
	t.Helper()
	registerFakeCoreOnce.Do(func() {
		xraycommon.Must(xraycommon.RegisterConfig((*wrapperspb.StringValue)(nil), func(_ context.Context, cfg interface{}) (interface{}, error) {
			key := cfg.(*wrapperspb.StringValue).GetValue()
			fakeCoreManagersMu.Lock()
			m := fakeCoreManagers[key]
			fakeCoreManagersMu.Unlock()
			if m == nil {
				return nil, errors.New("missing fake manager: " + key)
			}
			return m, nil
		}))
	})
	key := t.Name() + "|" + tag
	fakeCoreManagersMu.Lock()
	fakeCoreManagers[key] = manager
	fakeCoreManagersMu.Unlock()
	t.Cleanup(func() {
		fakeCoreManagersMu.Lock()
		delete(fakeCoreManagers, key)
		fakeCoreManagersMu.Unlock()
	})
	inboundCfg := &xray.InboundHandlerConfig{
		Tag:              tag,
		ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{}),
		ProxySettings:    serial.ToTypedMessage(wrapperspb.String(key)),
	}
	if err := c.AddNodeConfig(inboundCfg); err != nil {
		t.Fatal(err)
	}
}

func newTestXrayCore(t *testing.T) *XrayCore {
	t.Helper()
	cfg := conf.New()
	cfg.LogConfig.Level = "error"
	c := New(cfg, nil)
	if err := c.Start(&panel.ServerConfigResponse{Data: &panel.Data{Protocols: &[]panel.Protocol{}, PullInterval: 3600}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestBuildSSUsersGuardsShortUUIDAndUnknown2022Cipher(t *testing.T) {
	input := []panel.UserInfo{
		{Id: 1, Uuid: "short"},
		{Id: 2, Uuid: "0123456789abcdef"},
		{Id: 3, Uuid: "00000000-0000-0000-0000-000000000003"},
	}

	users128, matched128, bad128 := buildSSUsers("ss128", input, "2022-blake3-aes-128-gcm", "")
	if len(users128) != 2 || len(matched128) != 2 || len(bad128) != 1 {
		t.Fatalf("aes-128-gcm counts: users=%d matched=%d bad=%d", len(users128), len(matched128), len(bad128))
	}
	if bad128[0].Id != 1 || matched128[0].Id != 2 || matched128[1].Id != 3 {
		t.Fatalf("aes-128-gcm alignment: matched=%+v bad=%+v", matched128, bad128)
	}

	users256, matched256, bad256 := buildSSUsers("ss256", input, "2022-blake3-aes-256-gcm", "")
	if len(users256) != 1 || len(matched256) != 1 || len(bad256) != 2 {
		t.Fatalf("aes-256-gcm counts: users=%d matched=%d bad=%d", len(users256), len(matched256), len(bad256))
	}
	if matched256[0].Id != 3 || bad256[0].Id != 1 || bad256[1].Id != 2 {
		t.Fatalf("aes-256-gcm alignment: matched=%+v bad=%+v", matched256, bad256)
	}

	usersUnknown, matchedUnknown, badUnknown := buildSSUsers("ss-unknown", input, "2022-blake3-unknown", "")
	if len(usersUnknown) != 0 || len(matchedUnknown) != 0 || len(badUnknown) != len(input) {
		t.Fatalf("unknown 2022 cipher: users=%d matched=%d bad=%d", len(usersUnknown), len(matchedUnknown), len(badUnknown))
	}
}

func TestAddUsersIndexAlignmentAndBatchFallback(t *testing.T) {
	c := newTestXrayCore(t)
	const tag = "align-test"
	man := newFakeCoreUserManager()
	attachFakeCoreInbound(t, c, tag, man)

	uBad1 := panel.UserInfo{Id: 10, Uuid: "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz"}
	uGood1 := panel.UserInfo{Id: 20, Uuid: "00000000-0000-0000-0000-000000000020"}
	uBad2 := panel.UserInfo{Id: 30, Uuid: "not-a-valid-uuid-longer-than-36-characters"}
	uGood2 := panel.UserInfo{Id: 40, Uuid: "00000000-0000-0000-0000-000000000040"}
	uTransient := panel.UserInfo{Id: 50, Uuid: "00000000-0000-0000-0000-000000000050"}

	man.failBatchAdd = errors.New("batch add unavailable")
	man.failAddEmail[format.UserTag(tag, uTransient.Uuid)] = errors.New("transient add error")

	res, err := c.AddUsers(&AddUsersParams{
		Tag:      tag,
		NodeInfo: &panel.NodeInfo{Id: 1, Type: "vless", Protocol: &panel.Protocol{}},
		Users:    []panel.UserInfo{uBad1, uGood1, uBad2, uGood2, uTransient},
	})
	if err == nil {
		t.Fatal("expected transient add error")
	}
	if res.Added != 2 || len(res.Succeeded) != 2 || len(res.BadCredentials) != 2 {
		t.Fatalf("unexpected sync result: %+v", res)
	}
	if res.Succeeded[0].Id != 20 || res.Succeeded[1].Id != 40 {
		t.Fatalf("misaligned succeeded users: %+v", res.Succeeded)
	}
	if res.BadCredentials[0].Id != 10 || res.BadCredentials[1].Id != 30 {
		t.Fatalf("unexpected bad credentials: %+v", res.BadCredentials)
	}

	c.users.mapLock.RLock()
	got20 := c.users.uidMap[format.UserTag(tag, uGood1.Uuid)]
	got40 := c.users.uidMap[format.UserTag(tag, uGood2.Uuid)]
	_, has50 := c.users.uidMap[format.UserTag(tag, uTransient.Uuid)]
	c.users.mapLock.RUnlock()
	if got20 != 20 || got40 != 40 || has50 {
		t.Fatalf("uidMap misalignment: got20=%d got40=%d has50=%v", got20, got40, has50)
	}
}

func TestDelUsersIdempotentOnMissingAndBatchFallback(t *testing.T) {
	c := newTestXrayCore(t)
	const tag = "del-test"
	man := newFakeCoreUserManager()
	attachFakeCoreInbound(t, c, tag, man)

	u1 := panel.UserInfo{Id: 1, Uuid: "00000000-0000-0000-0000-000000000001"}
	u2 := panel.UserInfo{Id: 2, Uuid: "00000000-0000-0000-0000-000000000002"}
	u3 := panel.UserInfo{Id: 3, Uuid: "00000000-0000-0000-0000-000000000003"}
	uNeverAdded := panel.UserInfo{Id: 4, Uuid: "bad-cred-never-added"}

	info := &panel.NodeInfo{Id: 1, Type: "vless", Protocol: &panel.Protocol{}}
	if res, err := c.AddUsers(&AddUsersParams{Tag: tag, NodeInfo: info, Users: []panel.UserInfo{u1, u2, u3}}); err != nil || res.Added != 3 {
		t.Fatalf("seed add: %+v %v", res, err)
	}

	// Simulate u2 already missing from underlying userManager while still in uidMap.
	man.mu.Lock()
	delete(man.users, format.UserTag(tag, u2.Uuid))
	man.mu.Unlock()

	man.failBatchDel = errors.New("batch remove unavailable")
	man.failDelEmail[format.UserTag(tag, u3.Uuid)] = errors.New("transient remove error")

	delRes, err := c.DelUsers(&DelUsersParams{
		Tag:      tag,
		NodeInfo: info,
		Users:    []panel.UserInfo{uNeverAdded, u1, u2, u3},
	})
	if err == nil {
		t.Fatal("expected transient delete error for u3")
	}
	if len(delRes.Succeeded) != 3 {
		t.Fatalf("succeeded deletes = %+v, want uNeverAdded, u1, u2", delRes.Succeeded)
	}
	gotIDs := map[int]bool{}
	for _, u := range delRes.Succeeded {
		gotIDs[u.Id] = true
	}
	if !gotIDs[4] || !gotIDs[1] || !gotIDs[2] || gotIDs[3] {
		t.Fatalf("unexpected succeeded delete IDs: %+v", gotIDs)
	}

	c.users.mapLock.RLock()
	_, has1 := c.users.uidMap[format.UserTag(tag, u1.Uuid)]
	_, has2 := c.users.uidMap[format.UserTag(tag, u2.Uuid)]
	_, has3 := c.users.uidMap[format.UserTag(tag, u3.Uuid)]
	c.users.mapLock.RUnlock()
	if has1 || has2 || !has3 {
		t.Fatalf("uidMap after partial delete: has1=%v has2=%v has3=%v", has1, has2, has3)
	}
}
