package node

import (
	"context"
	"strings"
	"time"

	"github.com/perfect-panel/ppanel-node/api/panel"
	"github.com/perfect-panel/ppanel-node/common/logx"
	"github.com/perfect-panel/ppanel-node/common/serverstatus"
	"github.com/perfect-panel/ppanel-node/common/task"
	vCore "github.com/perfect-panel/ppanel-node/core"
)

func (c *Controller) startTasks(node *panel.NodeInfo) {
	// fetch user list task
	c.userListMonitorPeriodic = &task.Task{
		Name:     "userListMonitor",
		Interval: time.Duration(node.PullInterval) * time.Second,
		Execute:  c.userListMonitor,
		ReloadCh: c.server.ReloadCh,
	}
	_ = c.userListMonitorPeriodic.Start(false)
	logx.Node(c.tag).Info("用户列表监控任务已启动")
	// Lease renewals must not wait behind retries of failed traffic reports.
	c.onlinePeriodic = &task.Task{
		Name: "reportOnline", Interval: time.Duration(min(max(node.PushInterval, 1), 60)) * time.Second,
		Execute: c.reportOnline,
	}
	_ = c.onlinePeriodic.Start(false)
	if usesTLSCertificate(node) {
		switch node.Protocol.CertMode {
		case "none", "", "file", "self":
		default:
			c.renewCertPeriodic = &task.Task{
				Name:     "renewCert",
				Interval: time.Hour * 24,
				Execute:  c.renewCertTask,
				ReloadCh: c.server.ReloadCh,
			}
			logx.Node(c.tag).Info("证书定期更新任务已启动")
			// delay to start renewCert
			_ = c.renewCertPeriodic.Start(true)
		}
	}
}

func usesTLSCertificate(node *panel.NodeInfo) bool {
	if node == nil || node.Protocol == nil {
		return false
	}
	if node.Protocol.Security == "tls" {
		return true
	}
	switch node.Type {
	case "tuic", "hysteria", "hysteria2":
		mode := strings.TrimSpace(node.Protocol.CertMode)
		return mode != "" && mode != "none"
	default:
		return false
	}
}

func (c *Controller) userListMonitor(ctx context.Context) (err error) {
	// get user info
	newU, err := c.apiClient.GetUserList(ctx)
	if err != nil {
		logx.Node(c.tag).WithError(err).Error("获取用户列表失败")
		return nil
	}
	// get user alive
	newA, err := c.apiClient.GetUserAlive(ctx)
	if err != nil {
		logx.Node(c.tag).WithError(err).Error("获取在线列表失败")
	}
	// update alive list
	if newA != nil {
		c.limiter.UpdateAliveList(newA)
	}
	// update user list
	// newU == nil indicates 304 Not Modified; empty slice means the list is empty
	if newU == nil {
		return nil
	}
	deleted, added := compareUserList(c.userList, newU)
	var (
		delRes       vCore.DelUsersResult
		addRes       vCore.UserSyncResult
		transientErr bool
	)
	if len(deleted) > 0 {
		c.collectTraffic(0)
		// have deleted users
		var delErr error
		delRes, delErr = c.server.DelUsers(&vCore.DelUsersParams{
			Tag:      c.tag,
			Users:    deleted,
			NodeInfo: c.info,
		})
		if delErr != nil {
			transientErr = true
			logx.Node(c.tag).WithError(delErr).Error("删除用户失败")
		}
		if len(delRes.Succeeded) < len(deleted) {
			transientErr = true
			failedDelIDs := failedDeletedUserIDs(deleted, delRes.Succeeded)
			if len(failedDelIDs) > 0 && len(added) > 0 {
				filtered := make([]panel.UserInfo, 0, len(added))
				for _, user := range added {
					if _, failed := failedDelIDs[user.Id]; failed {
						continue
					}
					filtered = append(filtered, user)
				}
				added = filtered
			}
		}
	}
	if len(added) > 0 {
		// have added users
		var addErr error
		addRes, addErr = c.server.AddUsers(&vCore.AddUsersParams{
			Tag:      c.tag,
			NodeInfo: c.info,
			Users:    added,
		})
		if addErr != nil {
			transientErr = true
			logx.Node(c.tag).WithError(addErr).Error("添加用户失败")
		}
		if len(addRes.Succeeded)+len(addRes.BadCredentials) < len(added) {
			transientErr = true
		}
	}
	if len(addRes.Succeeded) > 0 || len(delRes.Succeeded) > 0 {
		// update Limiter incrementally with only succeeded users
		c.limiter.UpdateUser(c.tag, addRes.Succeeded, delRes.Succeeded)
	}
	c.userList = mergeUserList(c.userList, delRes.Succeeded, addRes.Succeeded, addRes.BadCredentials)
	if transientErr {
		c.apiClient.ResetUserListETag()
	}
	if len(addRes.Succeeded)+len(delRes.Succeeded)+len(addRes.BadCredentials) != 0 {
		logx.Node(c.tag).WithFields(map[string]interface{}{
			"user_deleted": len(delRes.Succeeded),
			"user_added":   len(addRes.Succeeded),
			"user_skipped": len(addRes.BadCredentials),
		}).Info("用户列表已更新")
	}
	return nil
}

func (c *Controller) reportOnline(ctx context.Context) error {
	if online, err := c.limiter.GetOnlineDevice(); err != nil {
		logx.Node(c.tag).WithError(err).Error("获取在线设备失败")
		return err
	} else {
		// Match the backend's per-report bound. Each ACK renews only that batch.
		for start := 0; start < len(*online); start += 10000 {
			batch := (*online)[start:min(start+10000, len(*online))]
			sentAt := time.Now()
			if err := c.apiClient.ReportNodeOnlineUsers(ctx, &batch); err != nil {
				logx.Node(c.tag).WithError(err).Error("上报在线用户失败")
				return err
			}
			c.limiter.OnlineReportAcknowledged(batch, sentAt)
		}
	}
	return nil
}

func (c *Controller) reportStatus(ctx context.Context) (err error) {
	CPU, Mem, Disk, Uptime, err := serverstatus.GetSystemInfo()
	if err != nil {
		logx.Node(c.tag).WithError(err).Error("获取系统信息失败")
	}
	err = c.apiClient.ReportNodeStatusContext(ctx,
		&panel.NodeStatus{
			CPU:    CPU,
			Mem:    Mem,
			Disk:   Disk,
			Uptime: Uptime,
		})
	if err != nil {
		logx.Node(c.tag).WithError(err).Error("上报节点状态失败")
	}

	return nil
}

func compareUserList(old, new []panel.UserInfo) (deleted, added []panel.UserInfo) {
	// Include the user ID and both limits, not only the authentication UUID.
	oldMap := make(map[panel.UserInfo]int, len(old))
	for i, user := range old {
		oldMap[user] = i
	}

	for _, user := range new {
		if _, exists := oldMap[user]; !exists {
			added = append(added, user)
		} else {
			delete(oldMap, user)
		}
	}

	for _, index := range oldMap {
		deleted = append(deleted, old[index])
	}

	return deleted, added
}

func failedDeletedUserIDs(deleted, succeeded []panel.UserInfo) map[int]struct{} {
	succeededCount := make(map[panel.UserInfo]int, len(succeeded))
	for _, user := range succeeded {
		succeededCount[user]++
	}
	failedIDs := make(map[int]struct{})
	for _, user := range deleted {
		if succeededCount[user] > 0 {
			succeededCount[user]--
			continue
		}
		failedIDs[user.Id] = struct{}{}
	}
	return failedIDs
}

func mergeUserList(old, deletedSucceeded, addedSucceeded, badCredentials []panel.UserInfo) []panel.UserInfo {
	removeCount := make(map[panel.UserInfo]int, len(deletedSucceeded))
	for _, user := range deletedSucceeded {
		removeCount[user]++
	}
	merged := make([]panel.UserInfo, 0, max(len(old)-len(deletedSucceeded), 0)+len(addedSucceeded)+len(badCredentials))
	for _, user := range old {
		if removeCount[user] > 0 {
			removeCount[user]--
			continue
		}
		merged = append(merged, user)
	}
	merged = append(merged, addedSucceeded...)
	merged = append(merged, badCredentials...)
	return merged
}
