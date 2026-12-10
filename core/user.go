package core

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/perfect-panel/ppanel-node/api/panel"
	"github.com/perfect-panel/ppanel-node/common/counter"
	"github.com/perfect-panel/ppanel-node/common/format"
	"github.com/perfect-panel/ppanel-node/common/logx"
	"github.com/perfect-panel/ppanel-node/core/app/dispatcher"
	"github.com/perfect-panel/ppanel-node/core/protocol/nowhere"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/anytls"
	hyaccount "github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/tuic"
	"github.com/xtls/xray-core/proxy/vless"
)

func (v *XrayCore) GetUserManager(tag string) (proxy.UserManager, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	handler, err := v.ihm.GetHandler(ctx, tag)
	if err != nil {
		return nil, fmt.Errorf("no such inbound tag: %s", err)
	}
	inboundInstance, ok := handler.(proxy.GetInbound)
	if !ok {
		return nil, fmt.Errorf("handler %s is not implement proxy.GetInbound", tag)
	}
	userManager, ok := inboundInstance.GetInbound().(proxy.UserManager)
	if !ok {
		return nil, fmt.Errorf("handler %s is not implement proxy.UserManager", tag)
	}
	return userManager, nil
}

func (vc *XrayCore) DelUsers(p *DelUsersParams) (res DelUsersResult, err error) {
	if p == nil {
		return res, fmt.Errorf("missing delete users parameters")
	}
	if len(p.Users) == 0 {
		return res, nil
	}
	userManager, err := vc.GetUserManager(p.Tag)
	if err != nil {
		return res, fmt.Errorf("get user manager error: %s", err)
	}
	vc.users.mapLock.Lock()
	defer vc.users.mapLock.Unlock()

	toRemove := make([]panel.UserInfo, 0, len(p.Users))
	toRemoveEmails := make([]string, 0, len(p.Users))
	for _, u := range p.Users {
		email := format.UserTag(p.Tag, u.Uuid)
		if _, exists := vc.users.uidMap[email]; !exists {
			vc.cleanupDeletedUser(p.Tag, email)
			res.Succeeded = append(res.Succeeded, u)
			continue
		}
		toRemove = append(toRemove, u)
		toRemoveEmails = append(toRemoveEmails, email)
	}
	if len(toRemove) == 0 {
		return res, nil
	}

	if batch, batched := userManager.(interface {
		RemoveUsers(context.Context, []string) error
	}); batched {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		batchErr := batch.RemoveUsers(ctx, toRemoveEmails)
		cancel()
		if batchErr == nil {
			for i, u := range toRemove {
				email := toRemoveEmails[i]
				delete(vc.users.uidMap, email)
				vc.cleanupDeletedUser(p.Tag, email)
				res.Succeeded = append(res.Succeeded, u)
			}
			return res, nil
		}
		logx.Node(p.Tag).WithError(batchErr).Error("批量删除用户失败，回退逐条删除")
	}

	var errs []error
	for i, u := range toRemove {
		email := toRemoveEmails[i]
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		remErr := userManager.RemoveUser(ctx, email)
		cancel()
		if remErr != nil && !isUserNotFoundError(remErr) {
			logx.Node(p.Tag).WithFields(map[string]interface{}{
				"uid": u.Id,
			}).WithError(remErr).Error("删除用户失败")
			errs = append(errs, remErr)
			continue
		}
		delete(vc.users.uidMap, email)
		vc.cleanupDeletedUser(p.Tag, email)
		res.Succeeded = append(res.Succeeded, u)
	}
	return res, errors.Join(errs...)
}

func (vc *XrayCore) cleanupDeletedUser(tag, email string) {
	if vc.dispatcher == nil {
		return
	}
	if v, ok := vc.dispatcher.Counter.Load(tag); ok {
		tc := v.(*counter.TrafficCounter)
		tc.Delete(email)
	}
	if v, ok := vc.dispatcher.LinkManagers.Load(email); ok {
		lm := v.(*dispatcher.LinkManager)
		lm.CloseAll()
		vc.dispatcher.LinkManagers.Delete(email)
	}
}

func isUserNotFoundError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not found") || strings.Contains(msg, "does not exist") || strings.Contains(msg, "not exist")
}

func (vc *XrayCore) GetUserTrafficSlice(tag string, mintraffic int) ([]panel.UserTraffic, error) {
	trafficSlice := make([]panel.UserTraffic, 0)
	vc.users.mapLock.RLock()
	defer vc.users.mapLock.RUnlock()
	if v, ok := vc.dispatcher.Counter.Load(tag); ok {
		c := v.(*counter.TrafficCounter)
		c.Counters.Range(func(key, value interface{}) bool {
			email := key.(string)
			traffic := value.(*counter.TrafficStorage)
			up := traffic.UpCounter.Load()
			down := traffic.DownCounter.Load()
			if up+down > int64(mintraffic) {
				up = traffic.UpCounter.Swap(0)
				down = traffic.DownCounter.Swap(0)
				if vc.users.uidMap[email] == 0 {
					c.Delete(email)
					return true
				}
				trafficSlice = append(trafficSlice, panel.UserTraffic{
					UID:      vc.users.uidMap[email],
					Upload:   up,
					Download: down,
				})
			}
			return true
		})
		if len(trafficSlice) == 0 {
			return nil, nil
		}
		return trafficSlice, nil
	}
	return nil, nil
}

func (v *XrayCore) AddUsers(p *AddUsersParams) (res UserSyncResult, err error) {
	if p == nil || p.NodeInfo == nil {
		return res, fmt.Errorf("missing add users parameters")
	}
	v.users.mapLock.Lock()
	defer v.users.mapLock.Unlock()
	var (
		users        []*protocol.User
		matchedUsers []panel.UserInfo
		bad          []panel.UserInfo
	)
	switch p.NodeInfo.Type {
	case "vmess":
		users, matchedUsers, bad = buildVmessUsers(p.Tag, p.Users)
	case "vless":
		var flow string
		if p.Protocol != nil {
			flow = p.Protocol.Flow
		}
		users, matchedUsers, bad = buildVlessUsers(p.Tag, p.Users, flow)
	case "trojan":
		users, matchedUsers, bad = buildTrojanUsers(p.Tag, p.Users)
	case "shadowsocks":
		var cipher, serverKey string
		if p.Protocol != nil {
			cipher = p.Protocol.Cipher
			serverKey = p.Protocol.ServerKey
		}
		users, matchedUsers, bad = buildSSUsers(p.Tag, p.Users, cipher, serverKey)
	case "hysteria2", "hysteria":
		users, matchedUsers, bad = buildHysteria2Users(p.Tag, p.Users)
	case "tuic":
		users, matchedUsers, bad = buildTuicUsers(p.Tag, p.Users)
	case "anytls":
		users, matchedUsers, bad = buildAnyTLSUsers(p.Tag, p.Users)
	case "nowhere":
		users, matchedUsers, bad = buildNowhereUsers(p.Tag, p.Users)
	default:
		return res, fmt.Errorf("unsupported node type: %s", p.NodeInfo.Type)
	}
	if len(bad) > 0 {
		res.BadCredentials = append(res.BadCredentials, bad...)
	}

	man, err := v.GetUserManager(p.Tag)
	if err != nil {
		return res, fmt.Errorf("get user manager error: %s", err)
	}

	parsed := make([]*protocol.MemoryUser, 0, len(users))
	parsedUsers := make([]panel.UserInfo, 0, len(users))
	for i, u := range users {
		mUser, parseErr := u.ToMemoryUser()
		if parseErr != nil {
			logx.Node(p.Tag).WithFields(map[string]interface{}{
				"uid": matchedUsers[i].Id,
			}).WithError(parseErr).Error("跳过无效用户凭据")
			res.BadCredentials = append(res.BadCredentials, matchedUsers[i])
			continue
		}
		parsed = append(parsed, mUser)
		parsedUsers = append(parsedUsers, matchedUsers[i])
	}
	if len(parsed) == 0 {
		return res, nil
	}

	if batch, ok := man.(interface {
		AddUsers(context.Context, []*protocol.MemoryUser) error
	}); ok {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		batchErr := batch.AddUsers(ctx, parsed)
		cancel()
		if batchErr == nil {
			for i, user := range parsed {
				v.users.uidMap[user.Email] = parsedUsers[i].Id
			}
			res.Succeeded = append(res.Succeeded, parsedUsers...)
			res.Added = len(res.Succeeded)
			return res, nil
		}
		logx.Node(p.Tag).WithError(batchErr).Error("批量添加用户失败，回退逐条添加")
	}

	var errs []error
	for i, mUser := range parsed {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		addErr := man.AddUser(ctx, mUser)
		cancel()
		if addErr != nil {
			logx.Node(p.Tag).WithFields(map[string]interface{}{
				"uid": parsedUsers[i].Id,
			}).WithError(addErr).Error("添加用户失败")
			errs = append(errs, addErr)
			continue
		}
		v.users.uidMap[mUser.Email] = parsedUsers[i].Id
		res.Succeeded = append(res.Succeeded, parsedUsers[i])
	}
	res.Added = len(res.Succeeded)
	return res, errors.Join(errs...)
}

func buildNowhereUsers(tag string, userInfo []panel.UserInfo) (users []*protocol.User, matchedUsers []panel.UserInfo, bad []panel.UserInfo) {
	users = make([]*protocol.User, 0, len(userInfo))
	matchedUsers = make([]panel.UserInfo, 0, len(userInfo))
	for i := range userInfo {
		if userInfo[i].Id <= 0 {
			logx.Node(tag).WithFields(map[string]interface{}{
				"uid": userInfo[i].Id,
			}).Error("跳过无效 nowhere 用户凭据: 非法订阅 ID")
			bad = append(bad, userInfo[i])
			continue
		}
		users = append(users, &protocol.User{
			Level:   0,
			Email:   format.UserTag(tag, userInfo[i].Uuid),
			Account: serial.ToTypedMessage(&nowhere.Account{Key: userInfo[i].Uuid}),
		})
		matchedUsers = append(matchedUsers, userInfo[i])
	}
	return users, matchedUsers, bad
}

func buildVmessUsers(tag string, userInfo []panel.UserInfo) (users []*protocol.User, matchedUsers []panel.UserInfo, bad []panel.UserInfo) {
	users = make([]*protocol.User, len(userInfo))
	matchedUsers = make([]panel.UserInfo, len(userInfo))
	for i := range userInfo {
		users[i] = buildVmessUser(tag, &userInfo[i])
		matchedUsers[i] = userInfo[i]
	}
	return users, matchedUsers, nil
}

func buildVmessUser(tag string, userInfo *panel.UserInfo) (user *protocol.User) {
	vmessAccount := &conf.VMessAccount{
		ID:       userInfo.Uuid,
		Security: "auto",
	}
	return &protocol.User{
		Level:   0,
		Email:   format.UserTag(tag, userInfo.Uuid),
		Account: serial.ToTypedMessage(vmessAccount.Build()),
	}
}

func buildVlessUsers(tag string, userInfo []panel.UserInfo, flow string) (users []*protocol.User, matchedUsers []panel.UserInfo, bad []panel.UserInfo) {
	users = make([]*protocol.User, len(userInfo))
	matchedUsers = make([]panel.UserInfo, len(userInfo))
	for i := range userInfo {
		users[i] = buildVlessUser(tag, &userInfo[i], flow)
		matchedUsers[i] = userInfo[i]
	}
	return users, matchedUsers, nil
}

func buildVlessUser(tag string, userInfo *panel.UserInfo, flow string) (user *protocol.User) {
	vlessAccount := &vless.Account{
		Id: userInfo.Uuid,
	}
	vlessAccount.Flow = flow
	return &protocol.User{
		Level:   0,
		Email:   format.UserTag(tag, userInfo.Uuid),
		Account: serial.ToTypedMessage(vlessAccount),
	}
}

func buildTrojanUsers(tag string, userInfo []panel.UserInfo) (users []*protocol.User, matchedUsers []panel.UserInfo, bad []panel.UserInfo) {
	users = make([]*protocol.User, len(userInfo))
	matchedUsers = make([]panel.UserInfo, len(userInfo))
	for i := range userInfo {
		users[i] = buildTrojanUser(tag, &userInfo[i])
		matchedUsers[i] = userInfo[i]
	}
	return users, matchedUsers, nil
}

func buildTrojanUser(tag string, userInfo *panel.UserInfo) (user *protocol.User) {
	trojanAccount := &trojan.Account{
		Password: userInfo.Uuid,
	}
	return &protocol.User{
		Level:   0,
		Email:   format.UserTag(tag, userInfo.Uuid),
		Account: serial.ToTypedMessage(trojanAccount),
	}
}

func buildSSUsers(tag string, userInfo []panel.UserInfo, cypher string, serverKey string) (users []*protocol.User, matchedUsers []panel.UserInfo, bad []panel.UserInfo) {
	users = make([]*protocol.User, 0, len(userInfo))
	matchedUsers = make([]panel.UserInfo, 0, len(userInfo))
	for i := range userInfo {
		u, err := buildSSUser(tag, &userInfo[i], cypher, serverKey)
		if err != nil {
			logx.Node(tag).WithFields(map[string]interface{}{
				"uid": userInfo[i].Id,
			}).WithError(err).Error("跳过无效 Shadowsocks 用户凭据")
			bad = append(bad, userInfo[i])
			continue
		}
		users = append(users, u)
		matchedUsers = append(matchedUsers, userInfo[i])
	}
	return users, matchedUsers, bad
}

func buildSSUser(tag string, userInfo *panel.UserInfo, cypher string, serverKey string) (*protocol.User, error) {
	if !strings.Contains(strings.ToLower(cypher), "2022") {
		ssAccount := &shadowsocks.Account{
			Password:   userInfo.Uuid,
			CipherType: getCipherFromString(cypher),
		}
		return &protocol.User{
			Level:   0,
			Email:   format.UserTag(tag, userInfo.Uuid),
			Account: serial.ToTypedMessage(ssAccount),
		}, nil
	}
	var keyLength int
	switch strings.ToLower(strings.TrimSpace(cypher)) {
	case "2022-blake3-aes-128-gcm":
		keyLength = 16
	case "2022-blake3-aes-256-gcm":
		keyLength = 32
	case "2022-blake3-chacha20-poly1305":
		keyLength = 32
	}
	if !(keyLength > 0 && len(userInfo.Uuid) >= keyLength) {
		return nil, fmt.Errorf("shadowsocks 2022: invalid key length %d for cipher %q (uuid len %d)", keyLength, cypher, len(userInfo.Uuid))
	}
	ssAccount := &shadowsocks_2022.Account{
		Key: base64.StdEncoding.EncodeToString([]byte(userInfo.Uuid[:keyLength])),
	}
	return &protocol.User{
		Level:   0,
		Email:   format.UserTag(tag, userInfo.Uuid),
		Account: serial.ToTypedMessage(ssAccount),
	}, nil
}

func getCipherFromString(c string) shadowsocks.CipherType {
	switch strings.ToLower(c) {
	case "aes-128-gcm", "aead_aes_128_gcm":
		return shadowsocks.CipherType_AES_128_GCM
	case "aes-256-gcm", "aead_aes_256_gcm":
		return shadowsocks.CipherType_AES_256_GCM
	case "chacha20-poly1305", "aead_chacha20_poly1305", "chacha20-ietf-poly1305":
		return shadowsocks.CipherType_CHACHA20_POLY1305
	case "xchacha20-poly1305", "aead_xchacha20_poly1305", "xchacha20-ietf-poly1305":
		return shadowsocks.CipherType_XCHACHA20_POLY1305
	default:
		return shadowsocks.CipherType_UNKNOWN
	}
}

func buildHysteria2Users(tag string, userInfo []panel.UserInfo) (users []*protocol.User, matchedUsers []panel.UserInfo, bad []panel.UserInfo) {
	users = make([]*protocol.User, len(userInfo))
	matchedUsers = make([]panel.UserInfo, len(userInfo))
	for i := range userInfo {
		users[i] = buildHysteria2User(tag, &userInfo[i])
		matchedUsers[i] = userInfo[i]
	}
	return users, matchedUsers, nil
}

func buildHysteria2User(tag string, userInfo *panel.UserInfo) (user *protocol.User) {
	hysteria2Account := &hyaccount.Account{
		Auth: userInfo.Uuid,
	}
	return &protocol.User{
		Level:   0,
		Email:   format.UserTag(tag, userInfo.Uuid),
		Account: serial.ToTypedMessage(hysteria2Account),
	}
}

func buildTuicUsers(tag string, userInfo []panel.UserInfo) (users []*protocol.User, matchedUsers []panel.UserInfo, bad []panel.UserInfo) {
	users = make([]*protocol.User, len(userInfo))
	matchedUsers = make([]panel.UserInfo, len(userInfo))
	for i := range userInfo {
		users[i] = buildTuicUser(tag, &userInfo[i])
		matchedUsers[i] = userInfo[i]
	}
	return users, matchedUsers, nil
}

func buildTuicUser(tag string, userInfo *panel.UserInfo) (user *protocol.User) {
	tuicAccount := &tuic.Account{
		Uuid:     userInfo.Uuid,
		Password: userInfo.Uuid,
	}
	return &protocol.User{
		Level:   0,
		Email:   format.UserTag(tag, userInfo.Uuid),
		Account: serial.ToTypedMessage(tuicAccount),
	}
}

func buildAnyTLSUsers(tag string, userInfo []panel.UserInfo) (users []*protocol.User, matchedUsers []panel.UserInfo, bad []panel.UserInfo) {
	users = make([]*protocol.User, len(userInfo))
	matchedUsers = make([]panel.UserInfo, len(userInfo))
	for i := range userInfo {
		users[i] = buildAnyTLSUser(tag, &userInfo[i])
		matchedUsers[i] = userInfo[i]
	}
	return users, matchedUsers, nil
}

func buildAnyTLSUser(tag string, userInfo *panel.UserInfo) (user *protocol.User) {
	anyTLSAccount := &anytls.Account{
		Password: userInfo.Uuid,
	}
	return &protocol.User{
		Level:   0,
		Email:   format.UserTag(tag, userInfo.Uuid),
		Account: serial.ToTypedMessage(anyTLSAccount),
	}
}
