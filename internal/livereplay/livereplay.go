// Package livereplay is the shared core of an on-wire stateful replay: open a
// live backend, arm host-RST suppression, and drive the engine against a target.
// Both the CLI and the web dashboard call it.
package livereplay

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/kvmukilan/livewire/internal/backend"
	"github.com/kvmukilan/livewire/internal/engine"
	"github.com/kvmukilan/livewire/internal/hoststack"
	"github.com/kvmukilan/livewire/internal/pcapio"
	"github.com/kvmukilan/livewire/internal/replay"
	"github.com/kvmukilan/livewire/internal/runstate"
	"github.com/kvmukilan/livewire/internal/wire"
)

// Config parameterises one live replay.
type Config struct {
	SessionID  string
	Flow       *engine.Flow
	Iface      string
	TargetIP   netip.Addr
	TargetPort uint16
	Seed       int64
	// LocalPort overrides the client port presented to the device. 0 means use
	// the capture's client port, which is the faithful choice for a single
	// replay. Repeating a replay must vary it: an identical 4-tuple sent again
	// lands in the device's TIME_WAIT state and gets reset, which would look
	// like a failure to reproduce rather than the artefact it is.
	LocalPort uint16
	NoGuard   bool              // skip host-RST suppression
	Trace     bool              // emit a per-frame TX/RX trace
	Verify    engine.VerifyMode // check live replies against the capture
	Adaptive  bool              // re-anchor the ACK clock on the live server's real output
	Pace      bool              // reproduce the capture's original inter-packet timing
	RawL4     bool              // replay the client's frames exactly as captured (no response gating)
}

type replayGuard interface {
	Release() error
	Describe() string
}

type runDependencies struct {
	openLive func(backend.LiveConfig) (*backend.LiveBackend, error)
	armGuard func(hoststack.Rule) (replayGuard, error)
	drive    func(context.Context, *engine.Flow, engine.Options, engine.ConvConfig, backend.PacketBackend) (engine.Outcome, uint32, error)
}

func defaultRunDependencies() runDependencies {
	return runDependencies{
		openLive: backend.OpenLive,
		armGuard: func(rule hoststack.Rule) (replayGuard, error) {
			return hoststack.Arm(rule)
		},
		drive: func(ctx context.Context, flow *engine.Flow, opts engine.Options, cfg engine.ConvConfig, b backend.PacketBackend) (engine.Outcome, uint32, error) {
			conv, err := engine.NewConversation(flow, opts, cfg)
			if err != nil {
				return engine.Outcome{}, 0, err
			}
			out, err := engine.DriveContext(ctx, conv, b, stepBudget(flow))
			return out, conv.LearnedServerISN(), err
		},
	}
}

// stepBudget bounds the engine's drive loop for flow. A step is one received
// frame, one retransmit-timer expiry or one pacing wake, so a healthy replay
// spends roughly one step per captured server segment plus a few for timers.
// A fixed cap therefore aborted long transfers (a 12 MB download is >10,000
// server segments) while they were progressing normally. Four steps per
// captured packet leaves room for a device that re-segments every reply in
// two, a pacing wake per client packet and retransmissions; the 10,000 floor
// keeps the old allowance for small flows. A peer that floods frames without
// advancing the conversation still exhausts the budget and is aborted.
func stepBudget(flow *engine.Flow) int {
	return 10000 + 4*len(flow.Packets)
}

// Result reports the outcome of a replay.
type Result struct {
	Outcome          engine.Outcome
	LearnedServerISN uint32
	GuardArmed       bool
	Verified         bool
	Matched          bool
	// Evidence is the actual post-rewrite TX and live RX traffic observed by the
	// replay backend. Callers can persist it as a pcap for an auditable run.
	Evidence []pcapio.Record
}

type evidenceBackend struct {
	backend.PacketBackend
	link   wire.LinkType
	frames []pcapio.Record
	sink   func(pcapio.Record) error
	bytes  int
}

func (e *evidenceBackend) record(frame []byte) error {
	if e.sink != nil {
		return e.sink(pcapio.Record{Time: e.Now(), CapLen: len(frame), OrigLen: len(frame), Data: frame, LinkType: e.link})
	}
	if e.bytes+len(frame) > 64<<20 {
		return fmt.Errorf("in-memory packet evidence exceeds 64 MiB; configure a streaming evidence sink")
	}
	b := append([]byte(nil), frame...)
	e.frames = append(e.frames, pcapio.Record{
		Time: e.Now(), CapLen: len(b), OrigLen: len(b), Data: b, LinkType: e.link,
	})
	e.bytes += len(frame)
	return nil
}

func (e *evidenceBackend) Send(frame []byte) error {
	if err := e.PacketBackend.Send(frame); err != nil {
		return err
	}
	return e.record(frame)
}

func (e *evidenceBackend) Recv(buf []byte, timeout time.Duration) (int, bool, error) {
	n, ok, err := e.PacketBackend.Recv(buf, timeout)
	if err == nil && ok {
		err = e.record(buf[:n])
	}
	return n, ok, err
}

// Run executes a stateful replay of cfg.Flow against the live target, sending
// progress and trace lines to log. It arms and releases the RST-suppression guard.
func Run(cfg Config, log func(string)) (Result, error) {
	return RunContext(context.Background(), cfg, log)
}

// RunContext executes a replay with cancellation propagated into the engine.
func RunContext(ctx context.Context, cfg Config, log func(string)) (res Result, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	id := cfg.SessionID
	if id == "" && cfg.Flow != nil {
		id = fmt.Sprintf("tcp:%s:%s:%d", cfg.Flow.Client, cfg.Flow.Server, cfg.Flow.CapClientISN.Uint32())
	}
	var saved *runstate.Result
	ctx, saved, err = replay.BeginSession(ctx, id, false)
	if err != nil {
		return res, err
	}
	if saved != nil {
		res.Outcome.Phase = engine.PhaseClosed
		res.Outcome.Sent = saved.Sent
		res.Verified = saved.Verified
		res.Matched = saved.Matched
		return res, nil
	}
	defer func() {
		err = errors.Join(err, replay.FinishSession(ctx, runstate.Result{Completed: res.Outcome.Succeeded() && err == nil, Verified: res.Verified, Matched: res.Matched, Sent: res.Outcome.Sent}))
		if err != nil {
			res.Matched = false
			res.Outcome.Aborted = true
			res.Outcome.Reason = err.Error()
		}
	}()
	if err = replay.RecordOperation(ctx, "intent", 0); err != nil {
		return res, err
	}
	return runContextWithDependencies(ctx, cfg, log, defaultRunDependencies())
}

func runContextWithDependencies(ctx context.Context, cfg Config, log func(string), deps runDependencies) (result Result, retErr error) {
	defer func() {
		if retErr != nil {
			result.Matched = false
			result.Outcome.Aborted = true
			result.Outcome.Reason = retErr.Error()
		}
	}()
	if log == nil {
		log = func(string) {}
	}
	f := cfg.Flow
	if f == nil {
		return Result{}, fmt.Errorf("livereplay: nil flow")
	}
	if !f.HasSyn || !f.HasSynAck {
		sf, serr := engine.SynthesizeHandshake(f)
		if serr != nil {
			return Result{}, fmt.Errorf("flow lacks a handshake and one can't be synthesized: %w", serr)
		}
		log("no handshake in capture; synthesizing a SYN to open the connection (experimental)")
		f = sf
	}
	localPort := f.Client.Port
	if cfg.LocalPort != 0 {
		localPort = cfg.LocalPort
		log(fmt.Sprintf("using local port %d instead of the captured %d so a repeated replay isn't reset as a duplicate connection", localPort, f.Client.Port))
	}
	log(fmt.Sprintf("live stateful replay: %s -> %s:%d on %s", f.Client, cfg.TargetIP, cfg.TargetPort, cfg.Iface))

	lb, err := deps.openLive(backend.LiveConfig{
		Iface: cfg.Iface, Target: cfg.TargetIP, TargetPort: cfg.TargetPort, LocalPort: localPort, Promisc: true,
	})
	if err != nil {
		return Result{}, err
	}
	defer func() {
		if err := lb.Backend.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close live backend: %w", err))
		}
	}()
	if caps := lb.Backend.Caps(); !caps.Has(backend.CanReceive | backend.StatefulSafe) {
		return Result{}, fmt.Errorf("backend lacks CanReceive|StatefulSafe; stateful replay cannot proceed")
	}

	var res Result
	if !cfg.NoGuard {
		rule := hoststack.Rule{TargetIP: cfg.TargetIP, TargetPort: cfg.TargetPort, LocalPort: localPort}
		exec := replay.Execution(ctx)
		if exec.Journal != nil {
			rule.Owner = exec.Journal.Owner()
			if err := exec.Journal.ResourceIntent(exec.SessionKey, runstate.Resource{Target: cfg.TargetIP.String(), TargetPort: cfg.TargetPort, LocalPort: localPort, Owner: rule.Owner}); err != nil {
				return res, err
			}
		}
		guard, gerr := deps.armGuard(rule)
		if gerr != nil {
			return Result{}, fmt.Errorf("host-RST suppression failed (%w); retry with the guard disabled to bypass "+
				"(the host kernel may then reset the connection)", gerr)
		}
		defer func() {
			if err := guard.Release(); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("release host-RST suppression: %w", err))
			} else if exec.Journal != nil {
				retErr = errors.Join(retErr, exec.Journal.ResourceReleased(exec.SessionKey))
			}
		}()
		log("host-RST suppression armed: " + guard.Describe())
		res.GuardArmed = true
	} else {
		log("host-RST suppression DISABLED (-no-rst-guard): the host kernel may reset the connection")
	}

	var wireBackend backend.PacketBackend = backend.NewMACRewriter(lb.Backend, lb.LocalMAC, lb.NextHopMAC)
	evidence := &evidenceBackend{PacketBackend: wireBackend, link: wireBackend.LinkType(), sink: replay.Execution(ctx).Evidence}
	var b backend.PacketBackend = backend.NewTupleRewriter(evidence, backend.TupleRewrite{
		CapturedClient: backend.TupleEndpoint{IP: f.Client.Addr, Port: f.Client.Port},
		CapturedServer: backend.TupleEndpoint{IP: f.Server.Addr, Port: f.Server.Port},
		LiveClient:     backend.TupleEndpoint{IP: lb.LocalIP, Port: localPort},
		LiveServer:     backend.TupleEndpoint{IP: cfg.TargetIP, Port: cfg.TargetPort},
	})
	if cfg.Trace {
		b = newTracer(b, log)
	}

	if cfg.Verify != engine.VerifyOff {
		log("reply verification: " + cfg.Verify.String() + " (waiting for and checking server replies against the capture)")
	}
	if cfg.Adaptive {
		log("adaptive clock: acking the live server's real output; a shorter/longer reply than the capture won't stall the flow")
	}
	if cfg.Pace {
		log("pacing: reproducing the capture's original inter-packet timing")
	}
	if cfg.RawL4 {
		log("raw-L4: replaying the client's frames exactly as captured (retransmits, RSTs, original acks)")
	}
	out, learnedServerISN, err := deps.drive(ctx, f, engine.Options{Seed: cfg.Seed},
		engine.ConvConfig{Verify: cfg.Verify, Adaptive: cfg.Adaptive, Pace: cfg.Pace, RawL4: cfg.RawL4}, b)
	res.Outcome = out
	res.LearnedServerISN = learnedServerISN
	res.Evidence = evidence.frames
	res.Verified = cfg.Verify != engine.VerifyOff && out.ComparedResponseBytes > 0
	res.Matched = res.Verified && out.RepliesMatched() && out.Succeeded() && err == nil
	if err != nil {
		return res, err
	}

	for _, line := range out.Log {
		log("  " + line)
	}
	if out.Succeeded() {
		log(fmt.Sprintf("SUCCESS: handshake-through-close completed; %d frames sent, %d retransmits", out.Sent, out.Retransmits))
	} else {
		log(fmt.Sprintf("replay ended in phase %s: %s (sent %d frames)", out.Phase, out.Reason, out.Sent))
	}
	if cfg.Verify != engine.VerifyOff {
		if out.RepliesMatched() {
			log(fmt.Sprintf("reply check: replies matched the capture (%d divergence note(s))", len(out.Mismatches)-out.ReplyMismatches))
		} else {
			log(fmt.Sprintf("reply check: %d structural divergence(s) from the capture", out.ReplyMismatches))
		}
	}
	return res, nil
}
