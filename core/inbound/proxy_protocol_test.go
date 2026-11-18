package inbound

import (
	"testing"

	"github.com/perfect-panel/ppanel-node/api/panel"
	coreConf "github.com/xtls/xray-core/infra/conf"
)

func TestBuildTransportSettingAcceptsProxyProtocolOnEveryTCPTransport(t *testing.T) {
	for _, transport := range []string{"tcp", "ws", "websocket", "httpupgrade", "grpc", "xhttp", "splithttp"} {
		t.Run(transport, func(t *testing.T) {
			stream, err := buildTransportSetting(&panel.NodeInfo{
				Protocol: &panel.Protocol{
					Transport:           transport,
					ServiceName:         "grpc-service",
					AcceptProxyProtocol: true,
				},
			})
			if err != nil {
				t.Fatalf("buildTransportSetting() error = %v", err)
			}
			if stream.SocketSettings == nil || !stream.SocketSettings.AcceptProxyProtocol {
				t.Fatalf("transport %s did not set sockopt acceptProxyProtocol", transport)
			}
		})
	}
}

func TestBuildTransportSettingLeavesSockoptUnsetWhenDisabled(t *testing.T) {
	stream, err := buildTransportSetting(&panel.NodeInfo{
		Protocol: &panel.Protocol{Transport: "tcp"},
	})
	if err != nil {
		t.Fatalf("buildTransportSetting() error = %v", err)
	}
	if stream.SocketSettings != nil {
		t.Fatalf("sockopt = %+v, want nil when the panel leaves the switch off", stream.SocketSettings)
	}
}

func TestBuildShadowsocksAcceptsProxyProtocolWithoutObfs(t *testing.T) {
	inbound := &coreConf.InboundDetourConfig{}
	err := buildShadowsocks(&panel.NodeInfo{
		Protocol: &panel.Protocol{
			Cipher:              "chacha20-ietf-poly1305",
			AcceptProxyProtocol: true,
		},
	}, inbound)
	if err != nil {
		t.Fatalf("buildShadowsocks() error = %v", err)
	}
	if inbound.StreamSetting == nil {
		t.Fatal("stream settings = nil, want a tcp stream carrying the sockopt")
	}
	if inbound.StreamSetting.SocketSettings == nil || !inbound.StreamSetting.SocketSettings.AcceptProxyProtocol {
		t.Fatal("shadowsocks inbound did not set sockopt acceptProxyProtocol")
	}
}

func TestBuildShadowsocksKeepsObfsStreamWhenAcceptingProxyProtocol(t *testing.T) {
	inbound := &coreConf.InboundDetourConfig{}
	err := buildShadowsocks(&panel.NodeInfo{
		Protocol: &panel.Protocol{
			Cipher:              "chacha20-ietf-poly1305",
			Obfs:                "http",
			ObfsHost:            "www.example.com",
			AcceptProxyProtocol: true,
		},
	}, inbound)
	if err != nil {
		t.Fatalf("buildShadowsocks() error = %v", err)
	}
	if inbound.StreamSetting.TCPSettings == nil || inbound.StreamSetting.TCPSettings.HeaderConfig == nil {
		t.Fatal("obfs header config was dropped")
	}
	if !inbound.StreamSetting.TCPSettings.AcceptProxyProtocol {
		t.Fatal("tcp settings lost acceptProxyProtocol")
	}
	if inbound.StreamSetting.SocketSettings == nil || !inbound.StreamSetting.SocketSettings.AcceptProxyProtocol {
		t.Fatal("obfs stream did not also set sockopt acceptProxyProtocol")
	}
}

func TestBuildShadowsocksLeavesStreamUnsetWhenProxyProtocolDisabled(t *testing.T) {
	inbound := &coreConf.InboundDetourConfig{}
	err := buildShadowsocks(&panel.NodeInfo{
		Protocol: &panel.Protocol{Cipher: "chacha20-ietf-poly1305"},
	}, inbound)
	if err != nil {
		t.Fatalf("buildShadowsocks() error = %v", err)
	}
	if inbound.StreamSetting != nil {
		t.Fatalf("stream settings = %+v, want nil for a plain shadowsocks inbound", inbound.StreamSetting)
	}
}

func TestBuildAnyTLSAcceptsProxyProtocol(t *testing.T) {
	inbound := &coreConf.InboundDetourConfig{}
	err := buildAnyTLS(&panel.NodeInfo{
		Protocol: &panel.Protocol{AcceptProxyProtocol: true},
	}, inbound)
	if err != nil {
		t.Fatalf("buildAnyTLS() error = %v", err)
	}
	if inbound.StreamSetting.SocketSettings == nil || !inbound.StreamSetting.SocketSettings.AcceptProxyProtocol {
		t.Fatal("anytls inbound did not set sockopt acceptProxyProtocol")
	}
}
