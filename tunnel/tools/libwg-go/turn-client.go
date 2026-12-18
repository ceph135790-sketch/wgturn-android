/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2023 The Pion community <https://pion.ly>
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

/*
#include <stdlib.h>
#include <android/log.h>
extern int wgProtectSocket(int fd);
extern const char* getNetworkDnsServers(long long network_handle);
*/
import "C"

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/cbeuw/connutil"
	"github.com/google/uuid"
	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/pion/logging"
	"github.com/pion/turn/v5"
	"golang.zx2c4.com/wireguard/android/vkteamsutil"
)

var turnClientTag = C.CString("WireGuard/TurnClient")

func turnLog(format string, args ...interface{}) {
	l := AndroidLogger{level: C.ANDROID_LOG_INFO, tag: turnClientTag}
	l.Printf(format, args...)
}

func protectControl(network, address string, c syscall.RawConn) error {
	return c.Control(func(fd uintptr) {
		C.wgProtectSocket(C.int(fd))
	})
}

func init() {
	os.Setenv("GODEBUG", "netdns=go")
}

//export wgNotifyNetworkChange
func wgNotifyNetworkChange() {
	// Clear DNS cache
	ClearCache()

	turnHTTPClient.CloseIdleConnections()
	turnLog("[NETWORK] Network change notified: HTTP connections cleared, DNS cache cleared")
}

var turnHTTPClient = &http.Client{
	Timeout: 20 * time.Second,
	Transport: &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: 30 * time.Second,
			Control: protectControl,
		}).DialContext,
		MaxIdleConns: 100,
		IdleConnTimeout: 90 * time.Second,
	},
}

type stream struct {
	ctx       context.Context
	id        int
	in        chan []byte
	out       net.PacketConn
	peer      atomic.Pointer[net.Addr] // Last seen addr from WireGuard
	ready     atomic.Bool
	sessionID []byte
	cert      *tls.Certificate
	watchdogTimeout int
	stats     *noDtlsStats
}

// Keep full UDP payload capacity: AWG I1/junk headers can exceed ordinary WG packet sizes.
const iPacketBuffMaxSize = 65535

// VK Teams TURN endpoints were verified to accept TURN over TLS on their
// advertised host:port. Use a certificate SAN-covered DNS name for SNI and
// normal x509 hostname verification; never disable certificate validation.
const vkTeamsTLSServerName = vkteamsutil.DefaultTLSServerName

var packetPool = sync.Pool{
    New: func() interface{} {
        return make([]byte, iPacketBuffMaxSize)
    },
}

// Metrics for diagnostics
var (
	dtlsTxDropCount   atomic.Uint64      // Drops in DTLS TX goroutine
	dtlsRxErrorCount  atomic.Uint64      // Errors in DTLS RX goroutine
	relayTxErrorCount atomic.Uint64      // Errors in relay TX
	relayRxErrorCount atomic.Uint64      // Errors in relay RX
	noDtlsTxDropCount atomic.Uint64      // Errors/drops in NoDTLS TX
	noDtlsRxErrorCount atomic.Uint64     // Errors in NoDTLS RX
)

// wgPacketTypeCounters is a best-effort legacy WireGuard prefix heuristic.
// AWG H1-H4 headers and custom junk can make these classifications opaque;
// packet-size counters below therefore count every datagram independently.
type wgPacketTypeCounters struct {
	initiation atomic.Uint64
	response   atomic.Uint64
	cookie     atomic.Uint64
	transport  atomic.Uint64
	other      atomic.Uint64
}

func (c *wgPacketTypeCounters) add(packet []byte) {
	if len(packet) < 4 {
		c.other.Add(1)
		return
	}
	switch binary.LittleEndian.Uint32(packet[:4]) {
	case 1:
		c.initiation.Add(1)
	case 2:
		c.response.Add(1)
	case 3:
		c.cookie.Add(1)
	case 4:
		c.transport.Add(1)
	default:
		c.other.Add(1)
	}
}

// noDtlsStats spans the complete local-UDP <-> TURN relay path.
// Counters are process-local and contain packet metadata only.
type packetSizeCounters struct {
	le64 atomic.Uint64
	le92 atomic.Uint64
	le128 atomic.Uint64
	le256 atomic.Uint64
	le512 atomic.Uint64
	le1024 atomic.Uint64
	gt1024 atomic.Uint64
	max atomic.Uint64
}

func (c *packetSizeCounters) add(size uint64) {
	switch {
	case size <= 64: c.le64.Add(1)
	case size <= 92: c.le92.Add(1)
	case size <= 128: c.le128.Add(1)
	case size <= 256: c.le256.Add(1)
	case size <= 512: c.le512.Add(1)
	case size <= 1024: c.le1024.Add(1)
	default: c.gt1024.Add(1)
	}
	for {
		old := c.max.Load()
		if size <= old || c.max.CompareAndSwap(old, size) { break }
	}
}

// logI1Packet records I1 datagram metadata without dumping the full payload.
func logI1Packet(stage string, streamID int, endpoint string, packet []byte, detail string) {
	digest := sha256.Sum256(packet)
	prefixLen := len(packet)
	if prefixLen > 16 {
		prefixLen = 16
	}
	turnLog("[AWG][I1][%s] stream=%d endpoint=%s bytes=%d prefix=%x sha256=%x%s",
		stage, streamID, endpoint, len(packet), packet[:prefixLen], digest, detail)
}

// turnWireCounters observes only outer TURN framing, never packet payloads.
type turnWireCounters struct {
	txPackets atomic.Uint64
	txBytes atomic.Uint64
	txErrors atomic.Uint64
	txSendIndication atomic.Uint64
	txChannelData atomic.Uint64
	txChannelBind atomic.Uint64
	txPermission atomic.Uint64
	txOther atomic.Uint64
	rxPackets atomic.Uint64
	rxBytes atomic.Uint64
	rxDataIndication atomic.Uint64
	rxChannelData atomic.Uint64
	rxChannelBindOK atomic.Uint64
	rxPermissionOK atomic.Uint64
	rxOther atomic.Uint64
}

func (c *turnWireCounters) recordTx(p []byte, n int, err error) {
	if err != nil { c.txErrors.Add(1); return }
	c.txPackets.Add(1)
	c.txBytes.Add(uint64(n))
	if len(p) >= 4 && p[0]&0xC0 == 0x40 {
		c.txChannelData.Add(1)
		return
	}
	if len(p) < 20 || p[0]&0xC0 != 0 { c.txOther.Add(1); return }
	switch binary.BigEndian.Uint16(p[:2]) {
	case 0x0016: c.txSendIndication.Add(1)
	case 0x0009: c.txChannelBind.Add(1)
	case 0x0008: c.txPermission.Add(1)
	default: c.txOther.Add(1)
	}
}

func (c *turnWireCounters) recordRx(p []byte, n int) {
	if n <= 0 { return }
	c.rxPackets.Add(1)
	c.rxBytes.Add(uint64(n))
	if len(p) >= 4 && p[0]&0xC0 == 0x40 {
		c.rxChannelData.Add(1)
		return
	}
	if len(p) < 20 || p[0]&0xC0 != 0 { c.rxOther.Add(1); return }
	switch binary.BigEndian.Uint16(p[:2]) {
	case 0x0017: c.rxDataIndication.Add(1)
	case 0x0109: c.rxChannelBindOK.Add(1)
	case 0x0108: c.rxPermissionOK.Add(1)
	default: c.rxOther.Add(1)
	}
}

type observedTurnPacketConn struct {
	net.PacketConn
	stats *noDtlsStats
}

func (c *observedTurnPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, addr)
	if c.stats != nil { c.stats.turnWire.recordTx(p, n, err) }
	return n, err
}

func (c *observedTurnPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil && c.stats != nil { c.stats.turnWire.recordRx(p[:n], n) }
	return n, addr, err
}


type turnTLSStreamCounters struct {
	active atomic.Bool

	appTxCalls atomic.Uint64
	appTxBytes atomic.Uint64
	appTxErrors atomic.Uint64
	appRxCalls atomic.Uint64
	appRxBytes atomic.Uint64
	appRxErrors atomic.Uint64

	txAllocate atomic.Uint64
	txCreatePermission atomic.Uint64
	txChannelBind atomic.Uint64
	txSendIndication atomic.Uint64
	txChannelData atomic.Uint64
	txOtherSTUN atomic.Uint64
	txInvalid atomic.Uint64
	txKeepalive atomic.Uint64

	rxAllocateSuccess atomic.Uint64
	rxAllocateError atomic.Uint64
	rxCreatePermissionSuccess atomic.Uint64
	rxCreatePermissionError atomic.Uint64
	rxChannelBindSuccess atomic.Uint64
	rxChannelBindError atomic.Uint64
	rxDataIndication atomic.Uint64
	rxChannelData atomic.Uint64
	rxOtherSTUN atomic.Uint64
	rxInvalid atomic.Uint64
	rxKeepalive atomic.Uint64
}

// observedTURNStreamConn observes decrypted TURN frames around Pion's STUNConn.
// It records only frame types and byte counts; payloads and credentials are never logged.
type observedTURNStreamConn struct {
	net.Conn
	stats *turnTLSStreamCounters

	readMu sync.Mutex
	readBuf []byte
	writeMu sync.Mutex
	writeBuf []byte
}

func (c *observedTURNStreamConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.stats != nil {
		if n > 0 {
			c.stats.appRxCalls.Add(1)
			c.stats.appRxBytes.Add(uint64(n))
			c.observeFrames(false, p[:n])
		}
		if err != nil {
			c.stats.appRxErrors.Add(1)
		}
	}
	return n, err
}

func (c *observedTURNStreamConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if c.stats != nil {
		if n > 0 {
			c.stats.appTxCalls.Add(1)
			c.stats.appTxBytes.Add(uint64(n))
			c.observeFrames(true, p[:n])
		}
		if err != nil {
			c.stats.appTxErrors.Add(1)
		}
	}
	return n, err
}

// parseTURNStreamFrame returns state 1 for a complete frame, 0 for incomplete,
// and -1 for invalid. TURN-over-stream frames are STUN messages or ChannelData.
func parseTURNStreamFrame(b []byte) (size int, isChannelData bool, method uint16, class uint8, state int) {
	if len(b) < 2 {
		return 0, false, 0, 0, 0
	}
	if len(b) >= 2 && b[0] == 13 && b[1] == 10 {
		return 2, false, 0, 0, 2 // TURN stream keepalive
	}

	typ := binary.BigEndian.Uint16(b[:2])
	if typ >= 0x4000 && typ <= 0x7fff {
		if len(b) < 4 {
			return 0, true, 0, 0, 0
		}
		payloadLen := int(binary.BigEndian.Uint16(b[2:4]))
		paddedLen := (payloadLen + 3) &^ 3
		total := 4 + paddedLen
		if len(b) < total {
			return 0, true, 0, 0, 0
		}
		return total, true, 0, 0, 1
	}

	if typ&0xc000 != 0 {
		return 0, false, 0, 0, -1
	}
	if len(b) < 8 {
		return 0, false, 0, 0, 0
	}
	if binary.BigEndian.Uint32(b[4:8]) != 0x2112a442 {
		return 0, false, 0, 0, -1
	}
	if len(b) < 20 {
		return 0, false, 0, 0, 0
	}
	total := 20 + int(binary.BigEndian.Uint16(b[2:4]))
	if len(b) < total {
		return 0, false, 0, 0, 0
	}
	method = (typ & 0x000f) | ((typ & 0x00e0) >> 1) | ((typ & 0x3e00) >> 2)
	class = uint8(((typ >> 4) & 0x01) | ((typ >> 7) & 0x02))
	return total, false, method, class, 1
}

func (c *observedTURNStreamConn) observeFrames(outbound bool, data []byte) {
	var mu *sync.Mutex
	var buf *[]byte
	if outbound {
		mu, buf = &c.writeMu, &c.writeBuf
	} else {
		mu, buf = &c.readMu, &c.readBuf
	}
	mu.Lock()
	defer mu.Unlock()

	*buf = append(*buf, data...)
	for len(*buf) > 0 {
		size, channelData, method, class, state := parseTURNStreamFrame(*buf)
		switch state {
		case 0:
			// Keep an incomplete tail for the next stream read/write.
			if len(*buf) > 65555 {
				if outbound {
					c.stats.txInvalid.Add(1)
				} else {
					c.stats.rxInvalid.Add(1)
				}
				*buf = nil
			}
			return
		case -1:
			if outbound {
				c.stats.txInvalid.Add(1)
			} else {
				c.stats.rxInvalid.Add(1)
			}
			// Do not interfere with the stream. Reset only the observer buffer.
			*buf = nil
			return
		case 2:
			if outbound {
				c.stats.txKeepalive.Add(1)
			} else {
				c.stats.rxKeepalive.Add(1)
			}
		case 1:
			c.stats.recordTURNFrame(outbound, channelData, method, class)
		}
		*buf = (*buf)[size:]
	}
}

func (s *turnTLSStreamCounters) recordTURNFrame(outbound, channelData bool, method uint16, class uint8) {
	if outbound {
		if channelData {
			s.txChannelData.Add(1)
			return
		}
		switch {
		case method == 3 && class == 0:
			s.txAllocate.Add(1)
		case method == 8 && class == 0:
			s.txCreatePermission.Add(1)
		case method == 9 && class == 0:
			s.txChannelBind.Add(1)
		case method == 6 && class == 1:
			s.txSendIndication.Add(1)
		case method == 4 && class == 0:
			s.txOtherSTUN.Add(1) // Refresh request
		default:
			s.txOtherSTUN.Add(1)
		}
		return
	}

	if channelData {
		s.rxChannelData.Add(1)
		return
	}
	switch {
	case method == 3 && class == 2:
		s.rxAllocateSuccess.Add(1)
	case method == 3 && class == 3:
		s.rxAllocateError.Add(1)
	case method == 8 && class == 2:
		s.rxCreatePermissionSuccess.Add(1)
	case method == 8 && class == 3:
		s.rxCreatePermissionError.Add(1)
	case method == 9 && class == 2:
		s.rxChannelBindSuccess.Add(1)
	case method == 9 && class == 3:
		s.rxChannelBindError.Add(1)
	case method == 7 && class == 1:
		s.rxDataIndication.Add(1)
	default:
		s.rxOtherSTUN.Add(1)
	}
}

type noDtlsStats struct {
	i1Expected atomic.Bool
	i1LocalSeen atomic.Bool
	i1TxPending atomic.Bool

	localInPackets atomic.Uint64
	localInBytes   atomic.Uint64
	queuePackets   atomic.Uint64
	queueBytes     atomic.Uint64
	queueDropNoStream atomic.Uint64
	queueDropFull     atomic.Uint64

	turnTxPackets atomic.Uint64
	turnTxBytes   atomic.Uint64
	turnTxErrors  atomic.Uint64
	turnTx92      atomic.Uint64
	txTypes       wgPacketTypeCounters

	turnRxPackets atomic.Uint64
	turnRxBytes   atomic.Uint64
	turnRx92      atomic.Uint64
	turnRxPeerPackets atomic.Uint64
	turnRxPeerBytes   atomic.Uint64
	turnRxSourceMismatch atomic.Uint64
	turnRxNoPeer atomic.Uint64
	rxTypes       wgPacketTypeCounters

	localOutPackets atomic.Uint64
	localOutBytes   atomic.Uint64
	localOutErrors  atomic.Uint64

	txPacketSizes packetSizeCounters
	rxPacketSizes packetSizeCounters
	turnWire turnWireCounters
	tlsStream turnTLSStreamCounters
}

func (s *noDtlsStats) logLoop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	turnLog("[PROXY] [VK Teams][RXTX] counters enabled; cumulative totals every 10s")

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			turnLog("[PROXY] [VK Teams][RXTX] local_in=%d/%dB queued=%d/%dB drop_no_stream=%d drop_queue_full=%d TURN_TX=%d/%dB TXerr=%d TX_92B=%d TX_wg{init=%d,resp=%d,cookie=%d,data=%d,other=%d} TX_packet_len{le64=%d,le92=%d,le128=%d,le256=%d,le512=%d,le1024=%d,gt1024=%d,max=%d} TURN_RX=%d/%dB RX_92B=%d RX_wg{init=%d,resp=%d,cookie=%d,data=%d,other=%d} RX_packet_len{le64=%d,le92=%d,le128=%d,le256=%d,le512=%d,le1024=%d,gt1024=%d,max=%d} peer_match=%d/%dB src_mismatch=%d no_peer=%d local_out=%d/%dB out_err=%d TURN_WIRE_TX=%d/%dB{send_ind=%d,channel_data=%d,channel_bind=%d,permission=%d,other=%d,err=%d} TURN_WIRE_RX=%d/%dB{data_ind=%d,channel_data=%d,bind_ok=%d,permission_ok=%d,other=%d}",
				s.localInPackets.Load(), s.localInBytes.Load(),
				s.queuePackets.Load(), s.queueBytes.Load(),
				s.queueDropNoStream.Load(), s.queueDropFull.Load(),
				s.turnTxPackets.Load(), s.turnTxBytes.Load(), s.turnTxErrors.Load(), s.turnTx92.Load(),
				s.txTypes.initiation.Load(), s.txTypes.response.Load(), s.txTypes.cookie.Load(), s.txTypes.transport.Load(), s.txTypes.other.Load(),
				s.txPacketSizes.le64.Load(), s.txPacketSizes.le92.Load(), s.txPacketSizes.le128.Load(), s.txPacketSizes.le256.Load(), s.txPacketSizes.le512.Load(), s.txPacketSizes.le1024.Load(), s.txPacketSizes.gt1024.Load(), s.txPacketSizes.max.Load(),
				s.turnRxPackets.Load(), s.turnRxBytes.Load(), s.turnRx92.Load(),
				s.rxTypes.initiation.Load(), s.rxTypes.response.Load(), s.rxTypes.cookie.Load(), s.rxTypes.transport.Load(), s.rxTypes.other.Load(),
				s.rxPacketSizes.le64.Load(), s.rxPacketSizes.le92.Load(), s.rxPacketSizes.le128.Load(), s.rxPacketSizes.le256.Load(), s.rxPacketSizes.le512.Load(), s.rxPacketSizes.le1024.Load(), s.rxPacketSizes.gt1024.Load(), s.rxPacketSizes.max.Load(),
				s.turnRxPeerPackets.Load(), s.turnRxPeerBytes.Load(), s.turnRxSourceMismatch.Load(), s.turnRxNoPeer.Load(),
				s.localOutPackets.Load(), s.localOutBytes.Load(), s.localOutErrors.Load(),
				s.turnWire.txPackets.Load(), s.turnWire.txBytes.Load(), s.turnWire.txSendIndication.Load(), s.turnWire.txChannelData.Load(), s.turnWire.txChannelBind.Load(), s.turnWire.txPermission.Load(), s.turnWire.txOther.Load(), s.turnWire.txErrors.Load(),
				s.turnWire.rxPackets.Load(), s.turnWire.rxBytes.Load(), s.turnWire.rxDataIndication.Load(), s.turnWire.rxChannelData.Load(), s.turnWire.rxChannelBindOK.Load(), s.turnWire.rxPermissionOK.Load(), s.turnWire.rxOther.Load())
			if s.tlsStream.active.Load() {
				turnLog("[PROXY] [VK Teams][TLS-IO] app_tx=%d/%dB write_err=%d tx{allocate=%d,create_perm=%d,channel_bind=%d,send_ind=%d,channel_data=%d,other_stun=%d,invalid=%d,keepalive=%d} app_rx=%d/%dB read_err=%d rx{allocate_ok=%d,allocate_error=%d,create_perm_ok=%d,create_perm_error=%d,channel_bind_ok=%d,channel_bind_error=%d,data_ind=%d,channel_data=%d,other_stun=%d,invalid=%d,keepalive=%d}",
					s.tlsStream.appTxCalls.Load(), s.tlsStream.appTxBytes.Load(), s.tlsStream.appTxErrors.Load(),
					s.tlsStream.txAllocate.Load(), s.tlsStream.txCreatePermission.Load(), s.tlsStream.txChannelBind.Load(), s.tlsStream.txSendIndication.Load(), s.tlsStream.txChannelData.Load(), s.tlsStream.txOtherSTUN.Load(), s.tlsStream.txInvalid.Load(), s.tlsStream.txKeepalive.Load(),
					s.tlsStream.appRxCalls.Load(), s.tlsStream.appRxBytes.Load(), s.tlsStream.appRxErrors.Load(),
					s.tlsStream.rxAllocateSuccess.Load(), s.tlsStream.rxAllocateError.Load(), s.tlsStream.rxCreatePermissionSuccess.Load(), s.tlsStream.rxCreatePermissionError.Load(), s.tlsStream.rxChannelBindSuccess.Load(), s.tlsStream.rxChannelBindError.Load(), s.tlsStream.rxDataIndication.Load(), s.tlsStream.rxChannelData.Load(), s.tlsStream.rxOtherSTUN.Load(), s.tlsStream.rxInvalid.Load(), s.tlsStream.rxKeepalive.Load())
			}
		}
	}
}

func (s *stream) run(link string, peer *net.UDPAddr, udp bool, useTLS bool, tlsServerName string, okchan chan<- struct{}, turnIp string, turnPort int, peerType string) {
	for {
		select {
		case <-s.ctx.Done(): return
		default:
		}

		err := func() error {
			s.ready.Store(false)
			sCtx, sCancel := context.WithCancel(s.ctx)
			defer sCancel()

			if globalGetCreds == nil {
				return fmt.Errorf("credentials function not initialized")
			}
			user, pass, addr, err := globalGetCreds(sCtx, link, s.id)
			if err != nil { return fmt.Errorf("TURN creds failed: %w", err) }
			if link == vkTeamsLinkPlaceholder {
				turnLog("[STREAM %d] [VK Teams] Credentials ready; setting up TURN session", s.id)
			}

			// Override TURN address if provided
			if turnIp != "" {
				_, origPort, _ := net.SplitHostPort(addr)
				if turnPort != 0 {
					addr = net.JoinHostPort(turnIp, fmt.Sprintf("%d", turnPort))
				} else if origPort != "" {
					addr = net.JoinHostPort(turnIp, origPort)
				} else {
					addr = turnIp
				}
				turnLog("[STREAM %d] Using custom TURN IP: %s", s.id, addr)
			} else if turnPort != 0 {
				origHost, _, _ := net.SplitHostPort(addr)
				addr = net.JoinHostPort(origHost, fmt.Sprintf("%d", turnPort))
				turnLog("[STREAM %d] Using custom TURN port: %s", s.id, addr)
			}

			if link == vkTeamsLinkPlaceholder {
				turnLog("[STREAM %d] [VK Teams] Dialing TURN server %s (%s)...", s.id, addr, vkTeamsTransportName(udp))
			} else {
				turnLog("[STREAM %d] Dialing TURN server %s...", s.id, addr)
			}
			// addr is already resolved during credential fetch via cascading DNS, so use DialContext without Resolver
			dialer := &net.Dialer{
				Timeout: 30 * time.Second,
				Control: protectControl,
			}
			var turnConn net.PacketConn
			if useTLS {
				c, err := dialer.DialContext(sCtx, "tcp", addr)
				if err != nil {
					return fmt.Errorf("TURN TLS/TCP dial failed: %w", err)
				}
				tlsConn := tls.Client(c, &tls.Config{
					ServerName: tlsServerName,
					MinVersion: tls.VersionTLS12,
					MaxVersion: tls.VersionTLS12,
				})
				if err := tlsConn.HandshakeContext(sCtx); err != nil {
					_ = c.Close()
					return fmt.Errorf("TURN TLS handshake failed: %w", err)
				}
				defer tlsConn.Close()
				turnLog("[STREAM %d] [VK Teams] TURN TLS connected (version=TLS 1.2, SNI=%s, certificate verification=enabled)",
					s.id, tlsServerName)
				var observedTLSConn net.Conn = tlsConn
				if s.stats != nil {
					s.stats.tlsStream.active.Store(true)
					observedTLSConn = &observedTURNStreamConn{Conn: tlsConn, stats: &s.stats.tlsStream}
				}
				turnConn = turn.NewSTUNConn(observedTLSConn)
			} else if udp {
				c, err := dialer.DialContext(sCtx, "udp", addr)
				if err != nil { return fmt.Errorf("TURN UDP dial failed: %w", err) }
				defer c.Close()
				baseConn := &connectedUDPConn{c.(*net.UDPConn)}
				if s.stats != nil {
					turnConn = &observedTurnPacketConn{PacketConn: baseConn, stats: s.stats}
				} else {
					turnConn = baseConn
				}
			} else {
				c, err := dialer.DialContext(sCtx, "tcp", addr)
				if err != nil { return fmt.Errorf("TURN TCP dial failed: %w", err) }
				defer c.Close()
				turnConn = turn.NewSTUNConn(c)
			}

			client, err := turn.NewClient(&turn.ClientConfig{
				STUNServerAddr: addr, TURNServerAddr: addr, Username: user, Password: pass,
				Conn: turnConn, LoggerFactory: logging.NewDefaultLoggerFactory(),
			})
			if err != nil { return fmt.Errorf("TURN client creation failed: %w", err) }
			defer client.Close()
			if err := client.Listen(); err != nil {
				// Check if this is an authentication error (stale credentials)
				if isAuthError(err) {
					if link == vkTeamsLinkPlaceholder {
						invalidateVkTeamsCredentials(s.id)
					} else {
						handleAuthError(s.id)
					}
				}
				if link == vkTeamsLinkPlaceholder {
					turnLog("[STREAM %d] [VK Teams] TURN Listen failed: %v", s.id, err)
				}
				return fmt.Errorf("TURN listen failed: %w", err)
			}

			if link == vkTeamsLinkPlaceholder {
				turnLog("[STREAM %d] [VK Teams] TURN Listen succeeded; sending Allocate request...", s.id)
			} else {
				turnLog("[STREAM %d] Requesting TURN allocation...", s.id)
			}
			relayConn, err := client.Allocate()
			if err != nil {
				// Check if this is an authentication error (stale credentials)
				if isAuthError(err) {
					if link == vkTeamsLinkPlaceholder {
						invalidateVkTeamsCredentials(s.id)
					} else {
						handleAuthError(s.id)
					}
				}
				if link == vkTeamsLinkPlaceholder {
					turnLog("[STREAM %d] [VK Teams] TURN Allocate failed: %v", s.id, err)
				}
				return fmt.Errorf("TURN allocation failed: %w", err)
			}
			defer relayConn.Close()

			turnLog("[STREAM %d] Allocated relay address: %s", s.id, relayConn.LocalAddr())
			if link == vkTeamsLinkPlaceholder {
				turnLog("[STREAM %d] [VK Teams] TURN Allocate succeeded", s.id)
			}

			// Delegate to mode-specific handler
			if peerType == "wireguard" {
				if link == vkTeamsLinkPlaceholder {
					turnLog("[STREAM %d] [VK Teams] Direct WireGuard relay active; DTLS is disabled", s.id)
				}
				return s.runNoDTLS(sCtx, relayConn, peer, okchan)
			}
			// proxy_v2 and proxy_v1 both use DTLS, but v2 sends session+stream handshake
			sendHandshake := peerType != "proxy_v1"
			return s.runDTLS(sCtx, relayConn, peer, okchan, sendHandshake)
		}()

		if err != nil && s.ctx.Err() == nil {
			if link == vkTeamsLinkPlaceholder {
				turnLog("[STREAM %d] [VK Teams] Session error: %v; reconnecting in 1s...", s.id, err)
			} else {
				turnLog("[STREAM %d] Error: %v. Reconnecting in 1s...", s.id, err)
			}
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(1 * time.Second):
			}
		}
	}
}

// runNoDTLS handles packet relay without DTLS obfuscation
func (s *stream) runNoDTLS(ctx context.Context, relayConn net.PacketConn, peer *net.UDPAddr, okchan chan<- struct{}) error {
	sCtx, sCancel := context.WithCancel(ctx)
	defer sCancel()

	turnLog("[STREAM %d] No DTLS mode - direct relay", s.id)
	turnLog("[STREAM %d] Forwarding to WireGuard server: %s", s.id, peer.String())

	wg := sync.WaitGroup{}
	wg.Add(2)

	// WireGuard backend (s.in channel) -> TURN -> WireGuard server (TX)
	go func() {
		defer wg.Done(); defer sCancel()
		for {
			select {
			case <-sCtx.Done(): return
			case b := <-s.in:
				isI1 := s.stats != nil && s.stats.i1TxPending.CompareAndSwap(true, false)
				if isI1 {
					logI1Packet("TX_ATTEMPT", s.id, peer.String(), b, "")
				}
				n, err := relayConn.WriteTo(b, peer)
				if isI1 {
					if err != nil {
						logI1Packet("TX_ERROR", s.id, peer.String(), b, fmt.Sprintf(" error=%v", err))
					} else {
						stage := "TX_OK"
						if n != len(b) {
							stage = "TX_SHORT_WRITE"
						}
						logI1Packet(stage, s.id, peer.String(), b, fmt.Sprintf(" written=%d/%d", n, len(b)))
					}
				}
				if err == nil && s.stats != nil {
					s.stats.turnTxPackets.Add(1)
					s.stats.turnTxBytes.Add(uint64(n))
					if n == 92 {
						s.stats.turnTx92.Add(1)
					}
					s.stats.txTypes.add(b)
					s.stats.txPacketSizes.add(uint64(len(b)))
				}
                packetPool.Put(b[:cap(b)])

                if err != nil {
					noDtlsTxDropCount.Add(1)
					if s.stats != nil {
						s.stats.turnTxErrors.Add(1)
					}
					turnLog("[STREAM %d] TX error: %v", s.id, err)
					return
				}
			}
		}
	}()

	// WireGuard server -> TURN -> WireGuard backend (s.out socket) (RX)
	go func() {
		defer wg.Done(); defer sCancel()
		buf := make([]byte, iPacketBuffMaxSize)
		for {
			n, from, err := relayConn.ReadFrom(buf)
			if err != nil {
				noDtlsRxErrorCount.Add(1)
				turnLog("[STREAM %d] RX error: %v", s.id, err)
				return
			}

			if s.stats != nil {
				s.stats.turnRxPackets.Add(1)
				s.stats.turnRxBytes.Add(uint64(n))
				if n == 92 {
					s.stats.turnRx92.Add(1)
				}
				s.stats.rxTypes.add(buf[:n])
				 s.stats.rxPacketSizes.add(uint64(n))
			}

			if from == nil || from.String() != peer.String() {
				if s.stats != nil {
					mismatch := s.stats.turnRxSourceMismatch.Add(1)
					if mismatch <= 3 {
						turnLog("[STREAM %d] [VK Teams][RXTX] TURN source mismatch #%d: got=%v expected=%s",
							s.id, mismatch, from, peer.String())
					}
				}
				continue
			}
			if s.stats != nil {
				s.stats.turnRxPeerPackets.Add(1)
				s.stats.turnRxPeerBytes.Add(uint64(n))
			}

			addr := s.peer.Load()
			if addr == nil {
				if s.stats != nil {
					s.stats.turnRxNoPeer.Add(1)
				}
				turnLog("[STREAM %d] RX: no peer address yet", s.id)
				continue
			}
			nWritten, err := s.out.WriteTo(buf[:n], *addr)
			if err != nil {
				noDtlsRxErrorCount.Add(1)
				if s.stats != nil {
					s.stats.localOutErrors.Add(1)
				}
				turnLog("[STREAM %d] RX write error: %v", s.id, err)
				return
			}
			if s.stats != nil {
				s.stats.localOutPackets.Add(1)
				s.stats.localOutBytes.Add(uint64(nWritten))
			}
		}
	}()

	s.ready.Store(true)
	select { case okchan <- struct{}{}: default: }

	wg.Wait()
	return nil
}

// runDTLS handles packet relay with DTLS obfuscation
func (s *stream) runDTLS(ctx context.Context, relayConn net.PacketConn, peer *net.UDPAddr, okchan chan<- struct{}, sendHandshake bool) error {
	sCtx, sCancel := context.WithCancel(ctx)
	defer sCancel()

	var dtlsConn *dtls.Conn

	c1, c2 := connutil.AsyncPacketPipe()
	defer c1.Close()
	defer c2.Close()

	dtlsConn, err := dtls.Client(c1, peer, &dtls.Config{
		Certificates: []tls.Certificate{*s.cert}, InsecureSkipVerify: true,
		ExtendedMasterSecret: dtls.RequireExtendedMasterSecret,
		CipherSuites: []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		ConnectionIDGenerator: dtls.OnlySendCIDGenerator(),
	})
	if err != nil { return fmt.Errorf("DTLS client creation failed: %w", err) }
	defer dtlsConn.Close()

	wg := sync.WaitGroup{}
	wg.Add(3)

	// Robust cleanup
	context.AfterFunc(sCtx, func() {
		relayConn.Close()
		c1.Close() // Breaks dtlsConn
	})

	// DTLS <-> Relay (via Pipe) - MUST start before handshake
	go func() {
		defer wg.Done(); defer sCancel()
		buf := make([]byte, iPacketBuffMaxSize)
		for {
			n, _, err := c2.ReadFrom(buf)
			if err != nil { return }
			if _, err := relayConn.WriteTo(buf[:n], peer); err != nil {
				relayTxErrorCount.Add(1)
				turnLog("[STREAM %d] Relay TX error: %v", s.id, err)
				return
			}
		}
	}()

	go func() {
		defer wg.Done(); defer sCancel()
		buf := make([]byte, iPacketBuffMaxSize)
		for {
			n, from, err := relayConn.ReadFrom(buf)
			if err != nil {
				relayRxErrorCount.Add(1)
				turnLog("[STREAM %d] Relay RX error: %v", s.id, err)
				return
			}
			if from.String() == peer.String() {
				if _, err := c2.WriteTo(buf[:n], peer); err != nil {
					relayTxErrorCount.Add(1)
					turnLog("[STREAM %d] Relay RX->Pipe error: %v", s.id, err)
					return
				}
			}
		}
	}()

	// Deadline updater
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sCtx.Done(): return
			case <-ticker.C:
				deadline := time.Now().Add(30 * time.Second)
				relayConn.SetDeadline(deadline)
				dtlsConn.SetDeadline(deadline)
				c2.SetDeadline(deadline)
			}
		}
	}()

	// Set explicit deadline for handshake
	turnLog("[STREAM %d] Starting DTLS handshake...", s.id)
	dtlsConn.SetDeadline(time.Now().Add(10 * time.Second))

	if err := dtlsConn.HandshakeContext(sCtx); err != nil {
		turnLog("[STREAM %d] DTLS handshake FAILED: %v", s.id, err)
		return fmt.Errorf("DTLS handshake timeout: %w", err)
	}

	// Clear deadline after successful handshake
	dtlsConn.SetDeadline(time.Time{})
	turnLog("[STREAM %d] DTLS handshake SUCCESS", s.id)

	// Session ID + Stream ID Handshake (17 bytes total) — only for Proxy v2
	if sendHandshake {
		dtlsConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		handshakeBuf := make([]byte, 17)
		copy(handshakeBuf[:16], s.sessionID)
		handshakeBuf[16] = byte(s.id)

		if _, err := dtlsConn.Write(handshakeBuf); err != nil {
			return fmt.Errorf("session ID handshake failed: %w", err)
		}
		dtlsConn.SetWriteDeadline(time.Time{})
	}

	s.ready.Store(true)
	select { case okchan <- struct{}{}: default: }

	var lastRx atomic.Int64
	lastRx.Store(time.Now().Unix())

	wg.Add(2)

	// WireGuard -> DTLS (TX)
	go func() {
		defer wg.Done(); defer sCancel()
		for {
			select {
			case <-sCtx.Done(): return
			case b := <-s.in:

				// Watchdog (only active if watchdogTimeout > 0)
				if s.watchdogTimeout > 0 && time.Since(time.Unix(lastRx.Load(), 0)) > time.Duration(s.watchdogTimeout)*time.Second {
				    packetPool.Put(b[:cap(b)])
					dtlsTxDropCount.Add(1)
					turnLog("[STREAM %d] TX watchdog timeout (%ds)", s.id, s.watchdogTimeout)
					return
				}

				_, err := dtlsConn.Write(b)
				packetPool.Put(b[:cap(b)])

				if err != nil {
					dtlsTxDropCount.Add(1)
					turnLog("[STREAM %d] TX error: %v", s.id, err)
					return
				}
			}
		}
	}()

	// DTLS -> WireGuard (RX)
	go func() {
		defer wg.Done(); defer sCancel()
		buf := make([]byte, iPacketBuffMaxSize)
		for {
			n, err := dtlsConn.Read(buf)
			if err != nil {
				dtlsRxErrorCount.Add(1)
				turnLog("[STREAM %d] RX error: %v", s.id, err)
				return
			}
			lastRx.Store(time.Now().Unix())
			if last := s.peer.Load(); last != nil {
				if _, err := s.out.WriteTo(buf[:n], *last); err != nil {
					dtlsRxErrorCount.Add(1)
					turnLog("[STREAM %d] RX write error: %v", s.id, err)
					return
				}
			}
		}
	}()

	wg.Wait()
	return nil
}

var currentTurnCancel context.CancelFunc
var turnMutex sync.Mutex

// Global credentials function for mode selection (set by wgTurnProxyStart)
var globalGetCreds getCredsFunc
//export wgTurnProxyStart
func wgTurnProxyStart(peerAddrC *C.char, vklinkC *C.char, modeC *C.char, n C.int, udp C.int, useTLSC C.int, tlsServerNameC *C.char, listenAddrC *C.char, turnIpC *C.char, turnPortC C.int, peerTypeC *C.char, streamsPerCredC C.int, watchdogTimeoutC C.int, networkHandleC C.longlong, awgI1ConfiguredC C.int) int32 {
	// Force initialization of resolver and HTTP client with current environment
	wgNotifyNetworkChange()

	// Initialize system DNS from the current network (fallback to predefined Yandex/Google)
	if networkHandleC != 0 {
		if dnsStr := C.getNetworkDnsServers(C.longlong(networkHandleC)); dnsStr != nil {
			dnsGo := C.GoString(dnsStr)
			C.free(unsafe.Pointer(dnsStr))
			servers := strings.Split(dnsGo, ",")
			InitSystemDns(servers)
		}
	}

	peerAddr := C.GoString(peerAddrC)
	vklink := C.GoString(vklinkC)
	mode := C.GoString(modeC)
	listenAddr := C.GoString(listenAddrC)
	turnIp := C.GoString(turnIpC)
	turnPort := int(turnPortC)
	peerType := C.GoString(peerTypeC)
	useTLS := useTLSC != 0
	tlsServerName := C.GoString(tlsServerNameC)
	if useTLS {
		normalizedSNI, sniErr := vkteamsutil.NormalizeTLSServerName(tlsServerName)
		if sniErr != nil {
			turnLog("[PROXY] Invalid TLS SNI hostname; refusing TLS startup")
			return -1
		}
		tlsServerName = normalizedSNI
	}
	streamsPerCred = int(streamsPerCredC)
	watchdogTimeout := int(watchdogTimeoutC)
	networkHandle := int64(networkHandleC)

	if useTLS && (mode != "vk_teams" || peerType != "wireguard" || udp != 0) {
		turnLog("[PROXY] Rejecting invalid experimental TLS settings (VK Teams + WireGuard + TCP selection required)")
		return -1
	}

	turnLog("[PROXY] Hub starting on %s (streams=%d, mode=%s, peerType=%s, streamsPerCred=%d, watchdogTimeout=%d, networkHandle=%d, tls=%t)", listenAddr, int(n), mode, peerType, streamsPerCred, watchdogTimeout, networkHandle, useTLS)
	turnMutex.Lock()
	if currentTurnCancel != nil { currentTurnCancel() }
	ctx, cancel := context.WithCancel(context.Background())
	currentTurnCancel = cancel
	turnMutex.Unlock()

	// Setup credentials function based on mode. The packet relay below remains
	// independent from the selected credential provider.
	switch mode {
	case "wb":
		turnLog("[PROXY] Using WB credential mode")
		globalGetCreds = func(ctx context.Context, link string, streamID int) (string, string, string, error) {
			return getCredsCached(ctx, link, streamID, wbFetch)
		}
	case "vk_teams":
		useUDP := udp != 0
		transportName := vkTeamsTransportName(useUDP)
		if useTLS {
			transportName = "TLS/TCP"
		}
		turnLog("[PROXY] [VK Teams] Guest credential mode selected (TURN transport=%s, peerType=%s)",
			transportName, peerType)
		globalGetCreds = func(ctx context.Context, _ string, streamID int) (string, string, string, error) {
			return getVkTeamsCredsCached(ctx, streamID, useUDP, useTLS)
		}
	default:
		turnLog("[PROXY] Using VK Link credential mode")
		parts := strings.Split(vklink, "join/")
		link := parts[len(parts)-1]
		if idx := strings.IndexAny(link, "/?#"); idx != -1 { link = link[:idx] }
		globalGetCreds = func(ctx context.Context, lk string, streamID int) (string, string, string, error) {
			return getCredsCached(ctx, lk, streamID, fetchVkCreds)
		}
	}

	var proxyStats *noDtlsStats
	if mode == "vk_teams" && peerType == "wireguard" {
		proxyStats = &noDtlsStats{}
		proxyStats.i1Expected.Store(awgI1ConfiguredC != 0)
		turnLog("[PROXY][AWG][I1] relay verification configured=%t", awgI1ConfiguredC != 0)
		go proxyStats.logLoop(ctx)
	}

	// Resolve peerAddr via cascading DNS (if it's a domain)
	var peer *net.UDPAddr
	host, port, err := net.SplitHostPort(peerAddr)
	if err == nil {
		if ip := net.ParseIP(host); ip == nil {
			// It's a domain name, resolve it
			resolvedIP, err := hostCache.Resolve(context.Background(), host)
			if err != nil {
				turnLog("[DNS] Warning: failed to resolve peer: %v, using original", err)
				peer, err = net.ResolveUDPAddr("udp", peerAddr)
				if err != nil { return -1 }
			} else {
				peerAddr = net.JoinHostPort(resolvedIP, port)
				//turnLog("[DNS] Resolved peer %s -> %s", host, resolvedIP)
				peer, err = net.ResolveUDPAddr("udp", peerAddr)
				if err != nil { return -1 }
			}
		} else {
			peer, err = net.ResolveUDPAddr("udp", peerAddr)
			if err != nil { return -1 }
		}
	} else {
		peer, err = net.ResolveUDPAddr("udp", peerAddr)
		if err != nil { return -1 }
	}

	if proxyStats != nil {
		if proxyStats.i1Expected.Load() {
			turnLog("[PROXY][AWG][I1] I1 is configured; first local UDP datagram will be traced to Proton endpoint %s", peer.String())
		} else {
			turnLog("[PROXY][AWG][I1] I1 is not configured; I1 TX tracing disabled for endpoint %s", peer.String())
		}
	}

	// The link value selects the matching credential namespace.
	// VK Teams deliberately uses a fixed placeholder: it has no call link/hash.
	var link string
	switch mode {
	case "wb":
		link = "wb"
	case "vk_teams":
		link = vkTeamsLinkPlaceholder
	default:
		parts := strings.Split(vklink, "join/")
		link = parts[len(parts)-1]
		if idx := strings.IndexAny(link, "/?#"); idx != -1 { link = link[:idx] }
	}

	lc, err := net.ListenPacket("udp", listenAddr)
	if err != nil { return -1 }
	context.AfterFunc(ctx, func() { lc.Close() })

	// Generate fresh Session ID for every run to avoid server-side conflicts
	sessionID, _ := uuid.New().MarshalBinary()
	turnLog("[PROXY] Session ID generated: %x", sessionID)

	// Generate DTLS certificate once for all streams to save CPU
	cert, err := selfsign.GenerateSelfSigned()
	if err != nil {
		turnLog("[PROXY] Failed to generate DTLS certificate: %v", err)
		return -1
	}

	ok := make(chan struct{}, int(n))
	streams := make([]*stream, int(n))
	for i := 0; i < int(n); i++ {
		streams[i] = &stream{ctx: ctx, id: i, in: make(chan []byte, 512), out: lc, sessionID: sessionID, cert: &cert, watchdogTimeout: watchdogTimeout, stats: proxyStats}
		go streams[i].run(link, peer, udp != 0, useTLS, tlsServerName, ok, turnIp, turnPort, peerType)
		time.Sleep(200 * time.Millisecond)
	}

	go func() {
		nStreams := int(len(streams))
		var lastUsed int = 0

		for {
		    b := packetPool.Get().([]byte)[:iPacketBuffMaxSize]
			nRead, addr, err := lc.ReadFrom(b)
			if err != nil {
			    packetPool.Put(b[:cap(b)])
			    return
			}

			if proxyStats != nil {
				proxyStats.localInPackets.Add(1)
				proxyStats.localInBytes.Add(uint64(nRead))
			}

			// I1 is emitted as the first separate UDP datagram in AWG-Go's
			// handshake SendBuffers sequence. Track it through relay TX.
			i1Candidate := false
			if proxyStats != nil && proxyStats.i1Expected.Load() &&
				proxyStats.i1LocalSeen.CompareAndSwap(false, true) {
				i1Candidate = true
				proxyStats.i1TxPending.Store(true)
				source := "unknown"
				if addr != nil {
					source = addr.String()
				}
				logI1Packet("LOCAL_RX", -1, source, b[:nRead], "")
			}

			// Round-Robin selection
			lastUsed = (lastUsed + 1) % nStreams

            var s *stream
            for i := 0; i < nStreams; i++ {
            	st := streams[(lastUsed+i)%nStreams]
            	if st.ready.Load() {
            		s = st
            		break
            	}
            }

            if s == nil {
				if proxyStats != nil {
					proxyStats.queueDropNoStream.Add(1)
				}
				if i1Candidate {
					proxyStats.i1TxPending.Store(false)
					logI1Packet("DROP_NO_READY_STREAM", -1, peer.String(), b[:nRead], "")
				}
                packetPool.Put(b[:cap(b)])
            	continue
            }

			returnAddr := addr
			s.peer.Store(&returnAddr)

			select {
			case s.in <- b[:nRead]:
				if proxyStats != nil {
					proxyStats.queuePackets.Add(1)
					proxyStats.queueBytes.Add(uint64(nRead))
				}
			default:
				if proxyStats != nil {
					proxyStats.queueDropFull.Add(1)
				}
				if i1Candidate {
					proxyStats.i1TxPending.Store(false)
					logI1Packet("DROP_QUEUE_FULL", s.id, peer.String(), b[:nRead], "")
				}
                packetPool.Put(b[:cap(b)])
			}
		}
	}()

	select {
	case <-ok:
		turnLog("[PROXY] First stream is ready, tunnel can start")
		return 0
	case <-ctx.Done():
		turnLog("[PROXY] PROXY startup cancelled")
		return -1
	}
}

//export wgTurnProxyStop
func wgTurnProxyStop() {
	turnMutex.Lock()
	defer turnMutex.Unlock()
	if currentTurnCancel != nil {
		turnLog("[PROXY] Stopping TURN proxy")
		currentTurnCancel()
		currentTurnCancel = nil
	}
}

type connectedUDPConn struct { *net.UDPConn }
func (c *connectedUDPConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }
