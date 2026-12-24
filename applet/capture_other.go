//go:build !linux

package applet

import "errors"

func openSource(Config) (PacketSource, error) {
	return nil, errors.New("实时抓包需要 Linux AF_PACKET")
}
