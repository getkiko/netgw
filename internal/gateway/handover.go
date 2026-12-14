//go:build !windows

package gateway

// A running gateway hands its endpoints to a new one (an upgrade without
// the VM's restart): the vfkit socket the VM's network device sends to,
// the control socket's listener and the forwards' listeners pass as file
// descriptors (SCM_RIGHTS) on the control socket, so the device, and who
// connects to the host ports, never see another socket.
//
// On one connection to the old gateway's control socket (A), the new one
// (B, `cua-netgw -takeover`), its network built from the same
// configuration:
//
//	B: handover 1
//	A: <state JSON>\n with the descriptors, in one message
//	   (vfkit socket, control listener, the listeners of the forwards
//	   it serves, in the order the state lists them); or "no <why>"
//	B: ready         (the state is its network's, the descriptors what
//	                 they say), or "no <why>"
//	A: commit        (it no longer reads the device's frames nor accepts)
//	B: serving       (it does both)
//	A exits.
//
// A only takes it from a process of its own user. B's whole exchange up
// to "ready" and "commit" has one time limit (HandoverTimeout); so has
// A's up to its "commit". Until "commit" nothing of A changed.
//
// The commit point is B's reading of "commit": from then on B serves.
// A, which no longer reads nor accepts once it sent it, waits for B's
// word without a limit: "serving", and it exits; or the connection's
// end, which B makes only without serving (it ended, or it gave the
// endpoints back), and A serves again, from its copies (the device's
// frames that came meanwhile wait in the socket). So at no time do both
// serve, and a B that never answers leaves A paused rather than both
// serving. Should B fail to say "serving" (A gone, or A serving again),
// B stops serving if A runs, and leaves the files to it.
//
// The new gateway connects to the exit once it serves (the exit's peer is
// the last that connected); the old one ended its connection at its
// pause, and connects again should it serve again.
//
// What does not pass: the gateway's stack's state, so the connections to
// the host ports and those A accepted on the forwards end. The guest's
// connections through the exit are the exit's: they go on (the packets of
// the pause aside, which are retransmitted).

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"

	"github.com/getkiko/netgw/internal/config"
)

// HandoverProtocol is the version of the exchange above.
const HandoverProtocol = 1

// HandoverTimeout bounds B's exchange up to "commit", and A's up to its
// "commit" (not its wait for "serving").
var HandoverTimeout = 4 * time.Second

// handoverState is what A says of itself.
type handoverState struct {
	Protocol int `json:"protocol"`
	// the device's address (its greeting is not said again)
	Peer    string   `json:"peer"`
	PID     int      `json:"pid"`
	Version string   `json:"version"`
	Network identity `json:"network"`
}

// identity is what the guest sees of a network: the gateway that takes
// one over must have the same (Forwards aside).
type identity struct {
	Subnet       string            `json:"subnet"`
	GatewayIP    string            `json:"gateway_ip"`
	GatewayMAC   string            `json:"gateway_mac"`
	HostIP       string            `json:"host_ip"`
	MTU          int               `json:"mtu"`
	StaticLeases map[string]string `json:"static_leases"`
	// Forwards, in A's state, are the forwards A serves, in the order of
	// their listeners' descriptors (a gateway before forwards changed
	// while running sent all of its configuration's here). They may
	// differ from B's: B goes on with the listeners of those it has, and
	// listens on the others; differs leaves them out.
	Forwards []config.Forward `json:"forwards"`
}

// identityOf is the identity of a checked configuration, its addresses
// written one way.
func identityOf(c *config.Config) identity {
	addr := func(s string) string {
		if a, err := netip.ParseAddr(s); err == nil {
			return a.String()
		}
		return s
	}
	mac := func(s string) string {
		if m, err := net.ParseMAC(s); err == nil {
			return m.String()
		}
		return s
	}
	id := identity{
		Subnet:       c.Subnet,
		GatewayIP:    addr(c.GatewayIP),
		GatewayMAC:   mac(c.GatewayMAC),
		HostIP:       addr(c.HostIP),
		MTU:          c.MTU,
		StaticLeases: map[string]string{},
		Forwards:     []config.Forward{},
	}
	if p, err := netip.ParsePrefix(c.Subnet); err == nil {
		id.Subnet = p.Masked().String()
	}
	for ip, m := range c.StaticLeases {
		id.StaticLeases[addr(ip)] = mac(m)
	}
	return id
}

// differs names what of b differs from a ("" when nothing).
func (a identity) differs(b identity) string {
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	var out []string
	for i := 0; i < va.NumField(); i++ {
		if va.Type().Field(i).Name == "Forwards" {
			continue
		}
		if !reflect.DeepEqual(va.Field(i).Interface(), vb.Field(i).Interface()) {
			name, _, _ := strings.Cut(va.Type().Field(i).Tag.Get("json"), ",")
			out = append(out, name)
		}
	}
	return strings.Join(out, ", ")
}

// handOver is A's side, on control connection c (read through r), after
// "handover <arg>".
func (s *Server) handOver(c net.Conn, r *bufio.Reader, arg string) {
	refuse := func(why string) {
		log.Infof("handover refused: %s", why)
		fmt.Fprintln(c, "no "+why)
	}
	if arg != fmt.Sprint(HandoverProtocol) {
		refuse(fmt.Sprintf("handover protocol %s: this gateway speaks %d", arg, HandoverProtocol))
		return
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		refuse("a handover takes a unix control socket")
		return
	}
	if err := samePeerUser(uc); err != nil {
		refuse(err.Error())
		return
	}
	s.handing.Lock()
	defer s.handing.Unlock()
	if s.ended() {
		refuse("this gateway is ending")
		return
	}
	// no reconfiguration meanwhile: B's is the configuration file's
	s.g.reconf.Lock()
	defer s.g.reconf.Unlock()
	s.mu.Lock()
	vf, ctl := s.vf, s.control
	s.mu.Unlock()
	if vf == nil {
		refuse("the VM's network device has not connected yet")
		return
	}
	if ctl == nil {
		refuse("no control socket")
		return
	}
	// copies first: what A sends and, should B not take it, serves again
	fds, served, err := s.dupEndpoints()
	if err != nil {
		refuse(err.Error())
		return
	}
	files := filesOf(fds)
	defer closeFiles(files)
	network := identityOf(s.g.cfg)
	network.Forwards = served
	state, err := json.Marshal(handoverState{
		Protocol: HandoverProtocol,
		Peer:     vf.peer.Name,
		PID:      os.Getpid(),
		Version:  s.g.Version,
		Network:  network,
	})
	if err != nil {
		refuse(err.Error())
		return
	}
	_ = c.SetDeadline(time.Now().Add(HandoverTimeout))
	if _, _, err := uc.WriteMsgUnix(append(state, '\n'), syscall.UnixRights(fds...), nil); err != nil {
		log.Warnf("handover: %v", err)
		return
	}
	line, err := r.ReadString('\n')
	if line = strings.TrimSpace(line); line != "ready" {
		if err != nil {
			line = err.Error()
		}
		log.Warnf("handover: the new gateway did not take over: %s; this one goes on", line)
		return
	}
	// from here on, A neither reads nor accepts
	if err := s.pauseAll(); err != nil {
		// (the VM went: nothing to hand over, nor to serve)
		log.Warnf("handover: %v", err)
		return
	}
	if _, err = io.WriteString(c, "commit\n"); err == nil {
		// B serves from its reading of "commit": its word, or its end,
		// without a limit (above)
		_ = c.SetDeadline(time.Time{})
		line, err = r.ReadString('\n')
	}
	if line = strings.TrimSpace(line); line != "serving" {
		if err != nil {
			line = err.Error()
		}
		log.Warnf("handover: the new gateway did not take over: %s; this one goes on", line)
		s.resume(files, served)
		return
	}
	log.Infof("handed over: the new gateway serves this VM's network")
	s.mu.Lock()
	p := s.paused
	s.mu.Unlock()
	p.next <- false
	s.finish(HandedOver)
}

// dupEndpoints copies the descriptors of the endpoints: the vfkit socket,
// the control listener, the listeners of the forwards served (served
// says which, in that order; one not listening has none). They do not
// pass to a process this one starts. g.reconf is held.
func (s *Server) dupEndpoints() ([]int, []config.Forward, error) {
	served, lns := s.g.fw.served()
	s.mu.Lock()
	defer s.mu.Unlock()
	var fds []int
	add := func(what string, c any) error {
		sc, ok := c.(syscall.Conn)
		if !ok {
			return fmt.Errorf("%s: no descriptor", what)
		}
		fd, err := dup(sc)
		if err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		fds = append(fds, fd)
		return nil
	}
	err := add("the vfkit socket", s.sock)
	if err == nil {
		err = add("the control socket", s.control)
	}
	for i, ln := range lns {
		if err != nil {
			break
		}
		err = add("forward "+served[i].Host, ln)
	}
	if err != nil {
		closeFDs(fds)
		return nil, nil, err
	}
	if served == nil {
		served = []config.Forward{}
	}
	return fds, served, nil
}

func dup(c syscall.Conn) (int, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return -1, err
	}
	fd, derr := -1, error(nil)
	if err := rc.Control(func(f uintptr) {
		fd, derr = unix.FcntlInt(f, unix.F_DUPFD_CLOEXEC, 0)
	}); err != nil {
		return -1, err
	}
	return fd, derr
}

func closeFDs(fds []int) {
	for _, fd := range fds {
		unix.Close(fd)
	}
}

// pauseAll stops reading the device's frames (they wait in the socket)
// and accepting on the control socket and the forwards (connections wait
// in the listeners' queues). The socket files stay.
func (s *Server) pauseAll() error {
	p := &pause{stopped: make(chan struct{}), next: make(chan bool, 1)}
	// (g.reconf is held: handOver's)
	fw := s.g.fw
	s.mu.Lock()
	s.paused = p
	sock, ctl := s.sock, s.control
	s.mu.Unlock()
	log.Infof("handing over: the VM's frames and the connections to the host ports wait for the new gateway")
	if ul, ok := ctl.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	ctl.Close()
	fw.close()
	// the exit's connection too: the new gateway's is the exit's peer
	// from its start
	s.g.kiko.halt()
	// the read in progress ends now
	_ = sock.SetReadDeadline(time.Now())
	// (the read deadline ends the read in progress; a device loop that
	// ended before the pause ended the server)
	select {
	case <-p.stopped:
		return nil
	case <-s.finished:
		return errors.New("the VM disconnected")
	}
}

// resume serves the endpoints again, from the copies (dupEndpoints', of
// the forwards served), once paused: the switch forgot the device when it
// stopped reading, and learns it again from its next frame, which the
// neighbors' table being emptied asks for (an ARP request goes to every
// device). g.reconf is held (handOver's).
func (s *Server) resume(files []*os.File, served []config.Forward) {
	if s.ended() {
		s.endPaused(VMGone)
		return
	}
	sock, ctl, inherited, err := endpointsOf(s.g.cfg, served, files)
	if err == nil {
		var list []config.Published
		if list, err = config.ParseForwards(s.g.network.Subnet, s.g.cfg.Forwards); err == nil {
			fw := s.g.newForwards(list, inherited)
			// (the connections the server carried go on: they are
			// these forwards' to close)
			fw.adopt(s.g.fw)
			s.g.fw = fw
		} else {
			closeEndpoints(sock, ctl, inherited)
		}
	}
	if err != nil {
		log.Errorf("this gateway cannot serve again: %v", err)
		s.endPaused(VMGone)
		return
	}
	s.g.stack.ClearNeighbors(1, ipv4.ProtocolNumber)
	s.mu.Lock()
	p := s.paused
	s.paused = nil
	s.sock, s.control = sock, ctl
	s.vf = &vfkitConn{UnixConn: sock, peer: s.vf.peer}
	s.mu.Unlock()
	go s.serveControl(ctl)
	s.g.kiko.start()
	p.next <- true
	log.Infof("handover undone: this gateway serves the VM's network again")
}

// endPaused ends a paused server.
func (s *Server) endPaused(o Outcome) {
	s.mu.Lock()
	p := s.paused
	s.mu.Unlock()
	if p != nil {
		p.next <- false
	}
	s.finish(o)
}

// filesOf owns descriptors as files.
func filesOf(fds []int) []*os.File {
	files := make([]*os.File, len(fds))
	for i, fd := range fds {
		files[i] = os.NewFile(uintptr(fd), "")
	}
	return files
}

func closeFiles(files []*os.File) {
	for _, f := range files {
		f.Close()
	}
}

// endpointsOf makes the endpoints of descriptors in dupEndpoints' order,
// checked against cfg, the forwards' against served, the forwards whose
// listeners they are (they hold copies: the files stay the caller's).
// The forwards' are by host address (netip.AddrPort's String).
func endpointsOf(cfg *config.Config, served []config.Forward, files []*os.File) (sock *net.UnixConn, ctl net.Listener, fws map[string]net.Listener, err error) {
	if len(served) > config.MaxForwards {
		return nil, nil, nil, fmt.Errorf("%d forwards, at most %d", len(served), config.MaxForwards)
	}
	if len(files) != 2+len(served) {
		return nil, nil, nil, fmt.Errorf("%d descriptors, not %d", len(files), 2+len(served))
	}
	var made []io.Closer
	defer func() {
		if err != nil {
			for _, c := range made {
				c.Close()
			}
		}
	}()
	c, err := net.FileConn(files[0])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("the vfkit socket: %w", err)
	}
	made = append(made, c)
	sock, ok := c.(*net.UnixConn)
	want := strings.TrimPrefix(cfg.Listen.Vfkit, "unixgram://")
	if !ok || sock.LocalAddr() == nil || sock.LocalAddr().String() != want {
		return nil, nil, nil, fmt.Errorf("the vfkit socket is %v, not %s", c.LocalAddr(), want)
	}
	ctl, err = net.FileListener(files[1])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("the control socket: %w", err)
	}
	made = append(made, ctl)
	if want := strings.TrimPrefix(cfg.Control, "unix://"); ctl.Addr().String() != want {
		return nil, nil, nil, fmt.Errorf("the control socket is %v, not %s", ctl.Addr(), want)
	}
	fws = map[string]net.Listener{}
	for i, f := range served {
		ln, err := net.FileListener(files[2+i])
		if err != nil {
			return nil, nil, nil, fmt.Errorf("forward %s: %w", f.Host, err)
		}
		made = append(made, ln)
		got, _ := netip.ParseAddrPort(ln.Addr().String())
		want, err := netip.ParseAddrPort(f.Host)
		if err != nil || got != want {
			return nil, nil, nil, fmt.Errorf("forward %s: the listener is at %v", f.Host, ln.Addr())
		}
		if fws[want.String()] != nil {
			return nil, nil, nil, fmt.Errorf("forward %s: listed twice", f.Host)
		}
		fws[want.String()] = ln
	}
	return sock, ctl, fws, nil
}

// Takeover is the endpoints a new gateway took over (TakeOver), once the
// old one committed.
type Takeover struct {
	Endpoints
	// From is the old gateway's process and version.
	FromPID     int
	FromVersion string
	conn        *net.UnixConn
}

// Serving tells the old gateway that this one serves the endpoints (it
// exits then). Call it once Start served them. An error: the old gateway
// did not hear it (it ended, or serves again: OldRuns says which).
func (t *Takeover) Serving() error {
	defer t.conn.Close()
	_ = t.conn.SetDeadline(time.Now().Add(HandoverTimeout))
	_, err := io.WriteString(t.conn, "serving\n")
	return err
}

// OldRuns reports whether the old gateway's process runs.
func (t *Takeover) OldRuns() bool {
	err := syscall.Kill(t.FromPID, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// Abandon gives the endpoints back to the old gateway (Start failed).
func (t *Takeover) Abandon() {
	t.conn.Close()
	for _, c := range []io.Closer{t.Vfkit, t.Control} {
		c.Close()
	}
	for _, ln := range t.Forwards {
		ln.Close()
	}
}

// TakeOver is B's side: it asks the gateway at the control socket of g's
// configuration for its endpoints. ready runs before B says "ready" (an
// error refuses). An error leaves the old gateway as it was (or as it is
// again: it took them back); so does ctx ending before "ready".
func (g *Gateway) TakeOver(ctx context.Context, ready func() error) (*Takeover, error) {
	path, ok := strings.CutPrefix(g.cfg.Control, "unix://")
	if !ok {
		return nil, errors.New("a handover takes a unix control socket")
	}
	c, err := net.DialTimeout("unix", path, HandoverTimeout)
	if err != nil {
		return nil, fmt.Errorf("the running gateway: %w", err)
	}
	conn := c.(*net.UnixConn)
	ok = false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	// one limit for the whole exchange
	_ = conn.SetDeadline(time.Now().Add(HandoverTimeout))
	if _, err := fmt.Fprintf(conn, "handover %d\n", HandoverProtocol); err != nil {
		return nil, fmt.Errorf("the running gateway: %w", err)
	}
	buf := make([]byte, 64<<10)
	oob := make([]byte, unix.CmsgSpace(4*(2+config.MaxForwards)))
	n, oobn, flags, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, fmt.Errorf("the running gateway: %w", err)
	}
	var fds []int
	if msgs, err := unix.ParseSocketControlMessage(oob[:oobn]); err == nil {
		for _, m := range msgs {
			if got, err := unix.ParseUnixRights(&m); err == nil {
				fds = append(fds, got...)
			}
		}
	}
	for _, fd := range fds {
		unix.CloseOnExec(fd)
	}
	// (made into endpoints below, which hold copies of their own)
	files := filesOf(fds)
	defer closeFiles(files)
	msg := strings.TrimSpace(string(buf[:n]))
	refuse := func(why string) error {
		fmt.Fprintln(conn, "no "+why)
		return errors.New(why)
	}
	if why, isNo := strings.CutPrefix(msg, "no "); isNo && len(fds) == 0 {
		return nil, fmt.Errorf("the running gateway refused: %s", why)
	}
	if flags&unix.MSG_CTRUNC != 0 {
		return nil, refuse("too many descriptors")
	}
	if !strings.HasSuffix(string(buf[:n]), "\n") {
		return nil, refuse("the state did not come whole")
	}
	var st handoverState
	if err := json.Unmarshal([]byte(msg), &st); err != nil {
		return nil, refuse("the state: " + err.Error())
	}
	if st.Protocol != HandoverProtocol {
		return nil, refuse(fmt.Sprintf("handover protocol %d", st.Protocol))
	}
	if d := identityOf(g.cfg).differs(st.Network); d != "" {
		return nil, refuse("the network differs (" + d + "): it is the VM's next start's")
	}
	if st.Peer == "" {
		return nil, refuse("no address of the VM's network device")
	}
	sock, ctl, fws, err := endpointsOf(g.cfg, st.Network.Forwards, files)
	if err != nil {
		return nil, refuse(err.Error())
	}
	if err := ctx.Err(); err != nil {
		closeEndpoints(sock, ctl, fws)
		return nil, refuse("this gateway is stopping")
	}
	if ready != nil {
		if err := ready(); err != nil {
			closeEndpoints(sock, ctl, fws)
			return nil, refuse(err.Error())
		}
	}
	if _, err := io.WriteString(conn, "ready\n"); err != nil {
		closeEndpoints(sock, ctl, fws)
		return nil, fmt.Errorf("the running gateway: %w", err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if strings.TrimSpace(line) != "commit" {
		closeEndpoints(sock, ctl, fws)
		if err == nil {
			err = fmt.Errorf("it said %q", strings.TrimSpace(line))
		}
		return nil, fmt.Errorf("the running gateway did not hand over: %w", err)
	}
	ok = true
	return &Takeover{
		Endpoints: Endpoints{
			Vfkit:    sock,
			Peer:     &net.UnixAddr{Name: st.Peer, Net: "unixgram"},
			Control:  ctl,
			Forwards: fws,
		},
		FromPID:     st.PID,
		FromVersion: st.Version,
		conn:        conn,
	}, nil
}

func closeEndpoints(sock *net.UnixConn, ctl net.Listener, fws map[string]net.Listener) {
	sock.Close()
	ctl.Close()
	for _, ln := range fws {
		ln.Close()
	}
}
