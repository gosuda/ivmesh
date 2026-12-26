// Package mobile exports a compact Go/C-ABI surface for Android VpnService and
// iOS NEPacketTunnelProvider extensions using ivmesh's mobile memory profile
// (well under iOS's 50 MiB extension ceiling).
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
	"sync/atomic"

	"gosuda.org/ivnp"

	"gosuda.org/ivmesh/internal/dataplane/device"
	"gosuda.org/ivmesh/internal/dataplane/engine"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

const (
	// DefaultMemoryLimitBytes enforces Go's soft GC target well under iOS's 50 MiB limit.
	DefaultMemoryLimitBytes int64 = 35 << 20
	// DefaultMobileMTU keeps TUN MTU fixed at RFC 8200's 1280-byte IPv6 minimum.
	DefaultMobileMTU = 1280
	// MinMobileMTU enforces the RFC 8200 IPv6 minimum link MTU.
	MinMobileMTU = 1280
	// MaxMobileMTU caps mobile TUN MTU to the maximum ivmesh VTLS MTU override.
	MaxMobileMTU = 1420
)

var (
	ErrAlreadyRunning = errors.New("mobile: tunnel already running")
	ErrNotRunning     = errors.New("mobile: tunnel not running")
	ErrInvalidMTU     = errors.New("mobile: invalid TUN MTU")
)

var (
	memLimitMu     sync.Mutex
	memLimitOrig   int64
	memLimitActive = make(map[*Controller]int64)
)

func acquireMemoryLimit(c *Controller, limit int64) {
	memLimitMu.Lock()
	defer memLimitMu.Unlock()
	if len(memLimitActive) == 0 {
		memLimitOrig = debug.SetMemoryLimit(limit)
		memLimitActive[c] = limit
		return
	}
	memLimitActive[c] = limit
	debug.SetMemoryLimit(minActiveMemoryLimitLocked())
}

func releaseMemoryLimit(c *Controller) {
	memLimitMu.Lock()
	defer memLimitMu.Unlock()
	if _, ok := memLimitActive[c]; !ok {
		return
	}
	delete(memLimitActive, c)
	if len(memLimitActive) == 0 {
		debug.SetMemoryLimit(memLimitOrig)
		return
	}
	debug.SetMemoryLimit(minActiveMemoryLimitLocked())
}

func minActiveMemoryLimitLocked() int64 {
	var minVal int64
	first := true
	for _, v := range memLimitActive {
		if first || v < minVal {
			minVal = v
			first = false
		}
	}
	return minVal
}

// SocketProtector protects underlay sockets from looping through the mobile VPN TUN
// (Android VpnService.protect(fd); nil on iOS where NEPacketTunnelProvider excludes its own sockets).
type SocketProtector interface {
	Protect(fd int) error
}

// TunnelConfig configures a mobile VPN tunnel session.
type TunnelConfig struct {
	MeshID            string
	TUNFD             int
	MTU               int
	StateDir          string
	MemoryLimitBytes  int64
	Protector         SocketProtector // optional: Android VpnService.protect; nil on iOS
	DeviceOverride    device.PacketDevice
	EngineConfig      *engine.EngineConfig
}

// MemoryProfile summarizes the enforced mobile resource limits for verification and telemetry.
type MemoryProfile struct {
	GoMemoryLimitBytes     int64  `json:"goMemoryLimitBytes"`
	MaxDestinations        int    `json:"maxDestinations"`
	MaxPendingPacketWrites int    `json:"maxPendingPacketWrites"`
	PacketQueueBytes       int64  `json:"packetQueueBytes"`
	DestMaxPackets         int    `json:"destMaxPackets"`
	DestMaxBytes           int64  `json:"destMaxBytes"`
	OutboundShards         int    `json:"outboundShards"`
	CoDelCapacity          int    `json:"codelCapacity"`
	BatchSize              int    `json:"batchSize"`
	OutboundOnly           bool   `json:"outboundOnly"`
	MaxSessions            int    `json:"maxSessions"`
}

// MobileProfile returns the exact mobile memory and IVNP resource profile.
func MobileProfile() MemoryProfile {
	lim := engine.MobileRouterLimits()
	pq := engine.MobilePacketQueue()
	return MemoryProfile{
		GoMemoryLimitBytes:     DefaultMemoryLimitBytes,
		MaxDestinations:        lim.MaxDestinations,
		MaxPendingPacketWrites: lim.MaxPendingPacketWrites,
		PacketQueueBytes:       lim.PacketQueueBytes,
		DestMaxPackets:         pq.MaxPackets,
		DestMaxBytes:           pq.MaxBytes,
		OutboundShards:         engine.OutboundShardCount(engine.ProfileMobile),
		CoDelCapacity:          engine.CoDelCapacity(engine.ProfileMobile),
		BatchSize:              device.MobileBatchSize,
		OutboundOnly:           true,
		MaxSessions:            16,
	}
}

// TunnelStatus is serialized by StatusJSON for Android/iOS host apps.
type TunnelStatus struct {
	Running         bool          `json:"running"`
	MeshID          string        `json:"meshId"`
	TUNName         string        `json:"tunName"`
	MTU             int           `json:"mtu"`
	ProtectorWired  bool          `json:"protectorWired"`
	NetworkChanges  uint64        `json:"networkChanges"`
	Profile         MemoryProfile `json:"profile"`
}

// Controller manages the lifecycle of one mobile ivmesh tunnel instance.
type Controller struct {
	mu             sync.Mutex
	running        bool
	cfg            TunnelConfig
	dev            device.PacketDevice
	eng            *engine.Engine
	memLimitSet    bool
	networkChanges atomic.Uint64
}

// NewController constructs a mobile Tunnel Controller.
func NewController() *Controller {
	return &Controller{}
}

// Start applies the mobile memory profile, wraps the injected TUN file descriptor
// (via CreateUnmonitoredTUNFromFD on Unix or DeviceOverride in tests), wires the
// optional Android SocketProtector into IVNP's WithSocketControl, and starts the tunnel.
func (c *Controller) Start(ctx context.Context, cfg TunnelConfig) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running {
		return ErrAlreadyRunning
	}
	if cfg.MTU == 0 {
		cfg.MTU = DefaultMobileMTU
	}
	if cfg.MTU < MinMobileMTU || cfg.MTU > MaxMobileMTU {
		return fmt.Errorf("%w: got %d, must be in [%d, %d]", ErrInvalidMTU, cfg.MTU, MinMobileMTU, MaxMobileMTU)
	}
	memLim := cfg.MemoryLimitBytes
	if memLim <= 0 {
		memLim = DefaultMemoryLimitBytes
	}

	acquireMemoryLimit(c, memLim)
	c.memLimitSet = true

	var dev device.PacketDevice
	var err error
	if cfg.DeviceOverride != nil {
		dev = cfg.DeviceOverride
	} else {
		dev, err = wrapUnmonitoredTUNFD(cfg.TUNFD, cfg.MTU)
		if err != nil {
			releaseMemoryLimit(c)
			c.memLimitSet = false
			return err
		}
	}

	if cfg.EngineConfig != nil {
		ec := *cfg.EngineConfig
		ec.Device = dev
		ec.TUNMTU = cfg.MTU
		ec.IVNP.Profile = engine.ProfileMobile
		ec.IVNP.Mode = engine.ModeClientOutboundOnly
		if cfg.Protector != nil {
			prot := cfg.Protector
			ec.IVNP.SocketControl = routing.SocketControlFunc(routing.SocketControlConfig{
				Protector: prot.Protect,
			})
		}
		eng, err := engine.New(ctx, ec)
		if err != nil {
			_ = dev.Close()
			releaseMemoryLimit(c)
			c.memLimitSet = false
			return fmt.Errorf("mobile: start engine: %w", err)
		}
		c.eng = eng
	}

	c.cfg = cfg
	c.dev = dev
	c.running = true
	return nil
}

// NotifyNetworkChange propagates OS Wi-Fi/cellular roaming events to the IVNP router
// and active peer control streams.
func (c *Controller) NotifyNetworkChange(ctx context.Context) error {
	c.mu.Lock()
	running := c.running
	eng := c.eng
	c.mu.Unlock()
	if !running {
		return ErrNotRunning
	}
	c.networkChanges.Add(1)
	if eng != nil {
		return eng.NotifyNetworkChange(ctx, ivnp.NetworkChangeTopology)
	}
	return nil
}

// StatusJSON returns a JSON-encoded TunnelStatus snapshot suitable for JNI/Swift bindings.
func (c *Controller) StatusJSON() (string, error) {
	c.mu.Lock()
	st := TunnelStatus{
		Running:        c.running,
		MeshID:         c.cfg.MeshID,
		MTU:            c.cfg.MTU,
		ProtectorWired: c.cfg.Protector != nil,
		NetworkChanges: c.networkChanges.Load(),
		Profile:        MobileProfile(),
	}
	if c.dev != nil {
		st.TUNName = c.dev.Name()
		st.MTU = c.dev.MTU()
	}
	if c.cfg.MemoryLimitBytes > 0 {
		st.Profile.GoMemoryLimitBytes = c.cfg.MemoryLimitBytes
	}
	c.mu.Unlock()

	raw, err := json.Marshal(st)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// Stop tears down the mobile engine and TUN device and restores the previous GC memory limit.
func (c *Controller) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	eng := c.eng
	dev := c.dev
	c.eng = nil
	c.dev = nil
	c.running = false
	if c.memLimitSet {
		releaseMemoryLimit(c)
		c.memLimitSet = false
	}
	c.mu.Unlock()

	var firstErr error
	if eng != nil {
		if err := eng.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if dev != nil {
		if err := dev.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
