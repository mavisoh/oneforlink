//go:build !windows

package tunnel

import (
	"errors"
	"net"
)

const MTU = 1400

const (
	UniVPNName = "OneForLink UniVPN"
	UniVPNGUID = "{C6F1A0D7-8E52-4B3A-9F6C-1D7B2E45A903}"
	EasyConnectName = "OneForLink EasyConnect"
	EasyConnectGUID = "{7B3E9A14-5C2D-4F81-9A6B-2D8E0C4F51A7}"
)

type Device struct{}

func EnsureWintun(string) error { return nil }

func IsElevated() bool { return false }

func RelaunchElevated(string, []string) error {
	return errors.New("全局 TUN 模式仅支持 Windows")
}

func Create(string, string, net.IP, []string, []string) (*Device, error) {
	return nil, errors.New("全局 TUN 模式仅支持 Windows")
}

func AddRoute(net.IP, string) error { return errors.New("全局 TUN 模式仅支持 Windows") }

func (d *Device) Read([]byte) (int, error)  { return 0, errors.New("unsupported") }
func (d *Device) Write([]byte) (int, error) { return 0, errors.New("unsupported") }
func (d *Device) Close() error              { return nil }
