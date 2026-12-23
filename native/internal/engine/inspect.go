package engine

import (
	"context"

	"github.com/sagernet/sing-box/option"
)

// Inspect creates the outbounds without starting them and reports what each
// one carries. The result is parallel to outbounds, with nil for an outbound
// sing-box rejects. Tags must be unique. It opens no connection.
func Inspect(ctx context.Context, outbounds []option.Outbound) []*OutboundInfo {
	infos := make([]*OutboundInfo, len(outbounds))
	if len(outbounds) == 0 || inspectAll(ctx, outbounds, infos) {
		return infos
	}
	// One invalid outbound fails the whole instance, so halve the set until
	// the invalid ones stand alone.
	if len(outbounds) > 1 {
		middle := len(outbounds) / 2
		copy(infos, Inspect(ctx, outbounds[:middle]))
		copy(infos[middle:], Inspect(ctx, outbounds[middle:]))
	}
	return infos
}

func inspectAll(ctx context.Context, outbounds []option.Outbound, infos []*OutboundInfo) bool {
	instance, err := newInstance(ctx, outbounds)
	if err != nil {
		return false
	}
	defer func() { _ = protectErr(instance.Close) }()
	for i, configured := range outbounds {
		outbound, found := instance.Outbound().Outbound(configured.Tag)
		if !found {
			return false
		}
		info := describe(outbound)
		infos[i] = &info
	}
	return true
}
