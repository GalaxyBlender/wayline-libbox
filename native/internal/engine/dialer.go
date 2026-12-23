// Package engine implements the Dialer instance behind the C ABI.
//
// Every asynchronous operation accepted by the engine completes exactly once
// through its done function, on a goroutine. A Dialer's close completion runs
// only after every done function of that Dialer and its connections returned.
package engine

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/GalaxyBlender/wayline-libbox/native/internal/protocols"
	"github.com/GalaxyBlender/wayline-libbox/native/internal/status"
)

// DialerConfig is the trusted outbound set a host hands to OpenDialer.
type DialerConfig struct {
	Outbounds []option.Outbound `json:"outbounds"`
}

// OutboundInfo describes one configured outbound.
type OutboundInfo struct {
	Tag          string   `json:"tag"`
	Type         string   `json:"type"`
	Network      []string `json:"network"`
	Dependencies []string `json:"dependencies"`
}

type Dialer struct {
	instance  *box.Box
	outbounds map[string]adapter.Outbound
	infos     []OutboundInfo

	// opCtx bounds every connect; cancelling it aborts pending connects.
	opCtx    context.Context
	opCancel context.CancelFunc

	mu        sync.Mutex
	closing   bool
	conns     map[connection]struct{}
	idle      chan struct{}
	callbacks sync.WaitGroup
}

// connection is a stream or packet session owned by a Dialer.
type connection interface {
	forceClose()
}

// OpenDialer validates config and starts an outbound-only sing-box instance.
func OpenDialer(config []byte) (*Dialer, error) {
	ctx := protocols.DialerContext(context.Background())
	var parsed DialerConfig
	if err := json.UnmarshalContextDisallowUnknownFields(ctx, config, &parsed); err != nil {
		return nil, status.Wrap(status.InvalidConfig, "parse dialer config", err)
	}
	if len(parsed.Outbounds) == 0 {
		return nil, status.New(status.InvalidConfig, "dialer config has no outbounds")
	}
	tags := make(map[string]struct{}, len(parsed.Outbounds))
	for i, outbound := range parsed.Outbounds {
		if strings.TrimSpace(outbound.Tag) == "" {
			return nil, status.New(status.InvalidConfig, "outbound["+itoa(i)+"] has no tag")
		}
		if _, duplicate := tags[outbound.Tag]; duplicate {
			return nil, status.New(status.InvalidConfig, "duplicate outbound tag "+quote(outbound.Tag))
		}
		tags[outbound.Tag] = struct{}{}
	}

	instance, err := newInstance(ctx, parsed.Outbounds)
	if err != nil {
		if status.Classify(err) == status.Internal {
			return nil, err
		}
		return nil, status.Wrap(status.InvalidConfig, "create dialer", err)
	}
	outbounds := make(map[string]adapter.Outbound, len(parsed.Outbounds))
	infos := make([]OutboundInfo, 0, len(parsed.Outbounds))
	for _, configured := range parsed.Outbounds {
		outbound, found := instance.Outbound().Outbound(configured.Tag)
		if !found {
			_ = protectErr(instance.Close)
			return nil, status.New(status.Internal, "outbound "+quote(configured.Tag)+" was not created")
		}
		// An unknown dependency would resolve to sing-box's implicit direct
		// outbound, silently bypassing the proxy.
		for _, dependency := range outbound.Dependencies() {
			if _, known := tags[dependency]; !known {
				_ = protectErr(instance.Close)
				return nil, status.New(status.InvalidConfig, "outbound "+quote(configured.Tag)+" depends on unknown outbound "+quote(dependency))
			}
		}
		outbounds[configured.Tag] = outbound
		infos = append(infos, describe(outbound))
	}
	if err := protectErr(instance.Start); err != nil {
		_ = protectErr(instance.Close)
		if status.Classify(err) == status.Internal {
			return nil, err
		}
		return nil, status.Wrap(status.InvalidConfig, "start dialer", err)
	}
	opCtx, opCancel := context.WithCancel(ctx)
	return &Dialer{
		instance:  instance,
		outbounds: outbounds,
		infos:     infos,
		opCtx:     opCtx,
		opCancel:  opCancel,
		conns:     make(map[connection]struct{}),
	}, nil
}

// newInstance creates a stopped outbound-only instance. Inspect uses it too, so
// an outbound that passes inspection is accepted by OpenDialer.
func newInstance(ctx context.Context, outbounds []option.Outbound) (*box.Box, error) {
	return protect(func() (*box.Box, error) {
		return box.New(box.Options{
			Context: ctx,
			Options: option.Options{
				Log:       &option.LogOptions{Disabled: true},
				Outbounds: outbounds,
			},
		})
	})
}

func describe(outbound adapter.Outbound) OutboundInfo {
	return OutboundInfo{
		Tag:          outbound.Tag(),
		Type:         outbound.Type(),
		Network:      slices.Clone(outbound.Network()),
		Dependencies: nonNil(outbound.Dependencies()),
	}
}

func (d *Dialer) Outbounds() []OutboundInfo {
	return slices.Clone(d.infos)
}

// ConnectTCP dials dest through the outbound tag.
func (d *Dialer) ConnectTCP(tag string, dest M.Socksaddr, timeout time.Duration, done func(*Stream, error)) (OpID, error) {
	outbound, err := d.lookup(tag, N.NetworkTCP, dest)
	if err != nil {
		return 0, err
	}
	return d.startConnect(timeout, func(ctx context.Context) (connection, error) {
		conn, err := outbound.DialContext(ctx, N.NetworkTCP, dest)
		if err != nil {
			return nil, err
		}
		return newStream(d, conn), nil
	}, func(c connection, err error) {
		stream, _ := c.(*Stream)
		done(stream, err)
	})
}

// OpenUDP opens a UDP session through the outbound tag. dest is the initial
// destination; datagrams may later be sent to other destinations.
func (d *Dialer) OpenUDP(tag string, dest M.Socksaddr, timeout time.Duration, done func(*Packet, error)) (OpID, error) {
	outbound, err := d.lookup(tag, N.NetworkUDP, dest)
	if err != nil {
		return 0, err
	}
	return d.startConnect(timeout, func(ctx context.Context) (connection, error) {
		conn, err := outbound.ListenPacket(ctx, dest)
		if err != nil {
			return nil, err
		}
		return newPacket(d, conn, dest), nil
	}, func(c connection, err error) {
		packet, _ := c.(*Packet)
		done(packet, err)
	})
}

func (d *Dialer) lookup(tag string, network string, dest M.Socksaddr) (adapter.Outbound, error) {
	if !dest.IsValid() || dest.Port == 0 {
		return nil, status.New(status.InvalidArgument, "invalid destination")
	}
	outbound, found := d.outbounds[tag]
	if !found {
		return nil, status.New(status.NotFound, "unknown outbound "+quote(tag))
	}
	if !slices.Contains(outbound.Network(), network) {
		return nil, status.New(status.Unsupported, "outbound "+quote(tag)+" does not support "+network)
	}
	return outbound, nil
}

func (d *Dialer) startConnect(timeout time.Duration, dial func(context.Context) (connection, error), done func(connection, error)) (OpID, error) {
	d.mu.Lock()
	if d.closing {
		d.mu.Unlock()
		return 0, status.New(status.Closed, "dialer is closed")
	}
	ctx, cancel := context.WithCancel(d.opCtx)
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(d.opCtx, timeout)
	}
	id := registerOp(cancel)
	d.callbacks.Add(1)
	d.mu.Unlock()

	go func() {
		defer d.callbacks.Done()
		c, err := protect(func() (connection, error) { return dial(ctx) })
		unregisterOp(id)
		cancel()
		if err == nil {
			err = d.adopt(c)
		}
		if err != nil {
			done(nil, status.Wrap(status.Classify(err), "connect", err))
			return
		}
		done(c, nil)
	}()
	return id, nil
}

// adopt registers a new connection, or closes it if the Dialer is closing.
func (d *Dialer) adopt(c connection) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closing {
		c.forceClose()
		return status.New(status.Cancelled, "dialer is closing")
	}
	d.conns[c] = struct{}{}
	return nil
}

func (d *Dialer) release(c connection) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.conns, c)
	if d.closing && len(d.conns) == 0 && d.idle != nil {
		close(d.idle)
		d.idle = nil
	}
}

// Close stops accepting operations, cancels pending connects and lets open
// connections drain for up to drain before closing them. done runs after all
// callbacks of this Dialer returned and the instance stopped.
func (d *Dialer) Close(drain time.Duration, done func(error)) error {
	d.mu.Lock()
	if d.closing {
		d.mu.Unlock()
		return status.New(status.Closed, "dialer is already closing")
	}
	d.closing = true
	idle := make(chan struct{})
	if len(d.conns) == 0 {
		close(idle)
	} else {
		d.idle = idle
	}
	d.mu.Unlock()
	d.opCancel()

	go func() {
		if drain > 0 {
			timer := time.NewTimer(drain)
			select {
			case <-idle:
			case <-timer.C:
			}
			timer.Stop()
		}
		d.mu.Lock()
		remaining := make([]connection, 0, len(d.conns))
		for c := range d.conns {
			remaining = append(remaining, c)
		}
		d.mu.Unlock()
		for _, c := range remaining {
			c.forceClose()
		}
		d.callbacks.Wait()
		err := protectErr(d.instance.Close)
		if err != nil {
			err = status.Wrap(status.Internal, "close dialer", err)
		}
		done(err)
	}()
	return nil
}
