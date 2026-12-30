// Package egress makes public-ingress unable to open a connection of its own
// (qits-3523, finding 1). At start, as user 1001 with CAP_NET_ADMIN from the
// binary's file capability, the process installs nftables rules in its own
// network namespace that drop every new outbound connection, checks that they
// block, then drops every capability it holds, sets no_new_privs and executes
// itself again. The bounding set stays the container's: with no_new_privs and
// no root nothing can gain a capability from it. So code that runs later, even
// with full control of the process, cannot remove the rules: changing
// nftables needs CAP_NET_ADMIN, which the process can never get back.
//
// The rules (table inet public_ingress, chain output, hook output, policy
// drop) accept only:
//   - packets of connections that already exist (ct state established,
//     related): the replies to inbound connections, which is how the
//     public port and the health check are answered;
//   - new connections over loopback to 127.0.0.1 or ::1: the container's
//     own health check (curl on localhost:8080). Docker's DNS on
//     127.0.0.11 is not among them: no name lookups.
//
// Everything else that leaves the namespace and starts a connection, TCP,
// UDP or ICMP, to the host, the routing mesh or the internet, is stopped:
// TCP is rejected with ICMP "administratively prohibited", which goes only
// to the local socket and ends its connect; anything else is dropped and the
// kernel answers the send with EPERM.
package egress

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"syscall"
)

// Table and Chain name what is installed.
const (
	Table = "public_ingress"
	Chain = "output"
)

// The netlink and nftables numbers used here (linux/netlink.h,
// linux/netfilter/nfnetlink.h, linux/netfilter/nf_tables.h).
const (
	netlinkNetfilter = 12

	nlmFRequest = 0x1
	nlmFAck     = 0x4
	nlmFCreate  = 0x400
	nlmFAppend  = 0x800

	nlmsgError = 0x2

	nfnlMsgBatchBegin = 0x10
	nfnlMsgBatchEnd   = 0x11
	nfnlSubsysNftable = 10

	nftMsgNewTable = 0
	nftMsgDelTable = 2
	nftMsgNewChain = 3
	nftMsgNewRule  = 6

	nfprotoInet = 1
	nfprotoIPv4 = 2
	nfprotoIPv6 = 10

	nfInetLocalOut = 3
	nfDrop         = 0
	nfAccept       = 1

	nlaFNested = 0x8000

	nftaTableName = 1

	nftaChainTable  = 1
	nftaChainName   = 3
	nftaChainHook   = 4
	nftaChainPolicy = 5
	nftaChainType   = 7
	nftaHookHooknum = 1
	nftaHookPrio    = 2

	nftaRuleTable       = 1
	nftaRuleChain       = 2
	nftaRuleExpressions = 4
	nftaListElem        = 1
	nftaExprName        = 1
	nftaExprData        = 2

	nftaDataValue   = 1
	nftaDataVerdict = 2
	nftaVerdictCode = 1

	nftRegVerdict = 0
	nftReg1       = 1

	nftaCtDreg  = 1
	nftaCtKey   = 2
	nftCtState  = 0
	nftaBwSreg  = 1
	nftaBwDreg  = 2
	nftaBwLen   = 3
	nftaBwMask  = 4
	nftaBwXor   = 5
	nftaCmpSreg = 1
	nftaCmpOp   = 2
	nftaCmpData = 3
	nftCmpEq    = 0
	nftCmpNeq   = 1

	nftaMetaDreg   = 1
	nftaMetaKey    = 2
	nftMetaOif     = 5
	nftMetaSkuid   = 10
	nftMetaNfproto = 15
	nftMetaL4proto = 16

	nftaRejectType                = 1
	nftaRejectIcmpCode            = 2
	nftRejectIcmpxUnreach         = 2
	nftRejectIcmpxAdminProhibited = 3
	ipprotoTCP                    = 6

	nftaPayloadDreg   = 1
	nftaPayloadBase   = 2
	nftaPayloadOffset = 3
	nftaPayloadLen    = 4
	nftPayloadNetwork = 1

	// ct state bits: 1 << (IP_CT_ESTABLISHED + 1), 1 << (IP_CT_RELATED + 1).
	ctStateEstablished = 1 << 1
	ctStateRelated     = 1 << 2

	loopbackIfindex = 1
)

// attr is one netlink attribute.
func attr(typ uint16, value []byte) []byte {
	n := 4 + len(value)
	b := make([]byte, (n+3)&^3)
	binary.NativeEndian.PutUint16(b[0:], uint16(n))
	binary.NativeEndian.PutUint16(b[2:], typ)
	copy(b[4:], value)
	return b
}

func nested(typ uint16, children ...[]byte) []byte {
	var v []byte
	for _, c := range children {
		v = append(v, c...)
	}
	return attr(typ|nlaFNested, v)
}

func str(s string) []byte { return append([]byte(s), 0) }

// be32 is the big-endian u32 nftables uses for its own numbers.
func be32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

// host32 is a register value as the kernel compares it: in host order.
func host32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

func expr(name string, data ...[]byte) []byte {
	return nested(nftaListElem, attr(nftaExprName, str(name)), nested(nftaExprData, data...))
}

func cmpEq(data []byte) []byte {
	return expr("cmp", attr(nftaCmpSreg, be32(nftReg1)), attr(nftaCmpOp, be32(nftCmpEq)),
		nested(nftaCmpData, attr(nftaDataValue, data)))
}

func meta(key uint32) []byte {
	return expr("meta", attr(nftaMetaKey, be32(key)), attr(nftaMetaDreg, be32(nftReg1)))
}

func payload(offset, length uint32) []byte {
	return expr("payload", attr(nftaPayloadDreg, be32(nftReg1)), attr(nftaPayloadBase, be32(nftPayloadNetwork)),
		attr(nftaPayloadOffset, be32(offset)), attr(nftaPayloadLen, be32(length)))
}

func accept() []byte {
	return expr("immediate", attr(1, be32(nftRegVerdict)),
		nested(2, nested(nftaDataVerdict, attr(nftaVerdictCode, be32(nfAccept)))))
}

func drop() []byte {
	return expr("immediate", attr(1, be32(nftRegVerdict)),
		nested(2, nested(nftaDataVerdict, attr(nftaVerdictCode, be32(nfDrop)))))
}

func matchUID(uid uint32) [][]byte {
	return [][]byte{
		meta(nftMetaSkuid),
		cmpEq(host32(uid)),
	}
}

// Rules are the expressions of each rule, in order.
func Rules() [][]byte {
	established := [][]byte{
		expr("ct", attr(nftaCtKey, be32(nftCtState)), attr(nftaCtDreg, be32(nftReg1))),
		expr("bitwise", attr(nftaBwSreg, be32(nftReg1)), attr(nftaBwDreg, be32(nftReg1)), attr(nftaBwLen, be32(4)),
			nested(nftaBwMask, attr(nftaDataValue, host32(ctStateEstablished|ctStateRelated))),
			nested(nftaBwXor, attr(nftaDataValue, host32(0)))),
		expr("cmp", attr(nftaCmpSreg, be32(nftReg1)), attr(nftaCmpOp, be32(nftCmpNeq)),
			nested(nftaCmpData, attr(nftaDataValue, host32(0)))),
		accept(),
	}
	loopback4 := [][]byte{
		meta(nftMetaOif), cmpEq(host32(loopbackIfindex)),
		meta(nftMetaNfproto), cmpEq([]byte{nfprotoIPv4}),
		payload(16, 4), cmpEq([]byte{127, 0, 0, 1}),
		accept(),
	}
	loopback6 := [][]byte{
		meta(nftMetaOif), cmpEq(host32(loopbackIfindex)),
		meta(nftMetaNfproto), cmpEq([]byte{nfprotoIPv6}),
		payload(24, 16), cmpEq([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}),
		accept(),
	}
	// TCP is rejected, not dropped: a dropped SYN makes connect() wait for
	// its timeout, while a reject ends it. The self-check knows the reject
	// by its ICMP code and its sender, this container's own address
	// (icmpError.fromRules). Everything else is dropped by the chain's
	// policy; the kernel answers a send with EPERM.
	rejectTCP := [][]byte{
		meta(nftMetaL4proto), cmpEq([]byte{ipprotoTCP}),
		expr("reject", attr(nftaRejectType, be32(nftRejectIcmpxUnreach)),
			attr(nftaRejectIcmpCode, []byte{nftRejectIcmpxAdminProhibited})),
	}
	var out [][]byte
	for _, r := range [][][]byte{established, loopback4, loopback6, rejectTCP} {
		var b []byte
		for _, e := range r {
			b = append(b, e...)
		}
		out = append(out, b)
	}
	return out
}

// RulesForUID are the expressions of each per-UID egress rule, in order, for
// standalone systemd hosts (public-153). Every rule is scoped to meta skuid
// <uid>, ending with an explicit drop, so the output chain keeps policy accept
// and all other host processes (SSH, unattended updates, etc.) are untouched.
func RulesForUID(uid uint32) [][]byte {
	prefix := matchUID(uid)
	established := append(append([][]byte{}, prefix...),
		expr("ct", attr(nftaCtKey, be32(nftCtState)), attr(nftaCtDreg, be32(nftReg1))),
		expr("bitwise", attr(nftaBwSreg, be32(nftReg1)), attr(nftaBwDreg, be32(nftReg1)), attr(nftaBwLen, be32(4)),
			nested(nftaBwMask, attr(nftaDataValue, host32(ctStateEstablished|ctStateRelated))),
			nested(nftaBwXor, attr(nftaDataValue, host32(0)))),
		expr("cmp", attr(nftaCmpSreg, be32(nftReg1)), attr(nftaCmpOp, be32(nftCmpNeq)),
			nested(nftaCmpData, attr(nftaDataValue, host32(0)))),
		accept(),
	)
	loopback4 := append(append([][]byte{}, prefix...),
		meta(nftMetaOif), cmpEq(host32(loopbackIfindex)),
		meta(nftMetaNfproto), cmpEq([]byte{nfprotoIPv4}),
		payload(16, 4), cmpEq([]byte{127, 0, 0, 1}),
		accept(),
	)
	loopback6 := append(append([][]byte{}, prefix...),
		meta(nftMetaOif), cmpEq(host32(loopbackIfindex)),
		meta(nftMetaNfproto), cmpEq([]byte{nfprotoIPv6}),
		payload(24, 16), cmpEq([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}),
		accept(),
	)
	rejectTCP := append(append([][]byte{}, prefix...),
		meta(nftMetaL4proto), cmpEq([]byte{ipprotoTCP}),
		expr("reject", attr(nftaRejectType, be32(nftRejectIcmpxUnreach)),
			attr(nftaRejectIcmpCode, []byte{nftRejectIcmpxAdminProhibited})),
	)
	dropOther := append(append([][]byte{}, prefix...), drop())
	var out [][]byte
	for _, r := range [][][]byte{established, loopback4, loopback6, rejectTCP, dropOther} {
		var b []byte
		for _, e := range r {
			b = append(b, e...)
		}
		out = append(out, b)
	}
	return out
}

// message is one netlink message with an nfgenmsg header.
func message(typ, flags uint16, seq uint32, family uint8, resID uint16, attrs ...[]byte) []byte {
	body := []byte{family, 0, byte(resID >> 8), byte(resID)}
	for _, a := range attrs {
		body = append(body, a...)
	}
	b := make([]byte, 16, 16+len(body))
	binary.NativeEndian.PutUint32(b[0:], uint32(16+len(body)))
	binary.NativeEndian.PutUint16(b[4:], typ)
	binary.NativeEndian.PutUint16(b[6:], flags)
	binary.NativeEndian.PutUint32(b[8:], seq)
	return append(b, body...)
}

func nft(msg uint16) uint16 { return nfnlSubsysNftable<<8 | msg }

// Batch is the whole change, one transaction: create the table if it is
// missing, delete it with anything in it, create it again with the chain
// and its rules. The kernel applies all of it or none. It returns the
// batch and the sequence numbers that must be acknowledged.
func Batch(seq uint32) ([]byte, []uint32) {
	return buildBatch(seq, nfDrop, Rules())
}

// BatchForUID is the atomic transaction for standalone hosts: table inet
// public_ingress, chain output with policy accept, and RulesForUID(uid) so
// only sockets owned by uid are locked out of new outbound connections.
func BatchForUID(seq, uid uint32) ([]byte, []uint32) {
	return buildBatch(seq, nfAccept, RulesForUID(uid))
}

func buildBatch(seq, policy uint32, rules [][]byte) ([]byte, []uint32) {
	var b []byte
	var acks []uint32
	add := func(m []byte, s uint32, ack bool) {
		b = append(b, m...)
		if ack {
			acks = append(acks, s)
		}
	}
	add(message(nfnlMsgBatchBegin, nlmFRequest, seq, 0, nfnlSubsysNftable), seq, false)
	table := attr(nftaTableName, str(Table))
	add(message(nft(nftMsgNewTable), nlmFRequest|nlmFCreate|nlmFAck, seq+1, nfprotoInet, 0, table), seq+1, true)
	add(message(nft(nftMsgDelTable), nlmFRequest|nlmFAck, seq+2, nfprotoInet, 0, table), seq+2, true)
	add(message(nft(nftMsgNewTable), nlmFRequest|nlmFCreate|nlmFAck, seq+3, nfprotoInet, 0, table), seq+3, true)
	add(message(nft(nftMsgNewChain), nlmFRequest|nlmFCreate|nlmFAck, seq+4, nfprotoInet, 0,
		attr(nftaChainTable, str(Table)), attr(nftaChainName, str(Chain)),
		nested(nftaChainHook, attr(nftaHookHooknum, be32(nfInetLocalOut)), attr(nftaHookPrio, be32(0))),
		attr(nftaChainPolicy, be32(policy)), attr(nftaChainType, str("filter"))), seq+4, true)
	s := seq + 5
	for _, r := range rules {
		add(message(nft(nftMsgNewRule), nlmFRequest|nlmFCreate|nlmFAppend|nlmFAck, s, nfprotoInet, 0,
			attr(nftaRuleTable, str(Table)), attr(nftaRuleChain, str(Chain)),
			attr(nftaRuleExpressions|nlaFNested, r)), s, true)
		s++
	}
	add(message(nfnlMsgBatchEnd, nlmFRequest, s, 0, nfnlSubsysNftable), s, false)
	return b, acks
}

// Install sends the batch to the kernel and waits for every
// acknowledgement. It needs CAP_NET_ADMIN in the network namespace.
func Install() error {
	batch, acks := Batch(uint32(os.Getpid()) << 8)
	return installBatch(batch, acks)
}

// ErrRootUID is returned when InstallForUID is asked to lock UID 0.
var ErrRootUID = errors.New("refusing to lock egress for UID 0 (root)")

// InstallForUID atomically installs the per-UID egress lock for uid on a
// standalone Linux host. It refuses UID 0 so root/SSH/system updates can never
// be locked out, and fails closed with a clear error when nftables is
// unavailable.
func InstallForUID(uid uint32) error {
	if uid == 0 {
		return ErrRootUID
	}
	batch, acks := BatchForUID(uint32(os.Getpid())<<8, uid)
	if err := installBatch(batch, acks); err != nil {
		return fmt.Errorf("install per-UID nftables egress lock for uid %d (requires a Linux KVM host with nftables and CAP_NET_ADMIN): %w", uid, err)
	}
	return nil
}

func installBatch(batch []byte, acks []uint32) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkNetfilter)
	if err != nil {
		return fmt.Errorf("open a netfilter netlink socket: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("bind the netlink socket: %w", err)
	}
	tv := syscall.Timeval{Sec: 5}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	if err := syscall.Sendto(fd, batch, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("send the nftables batch: %w", err)
	}
	want := map[uint32]bool{}
	for _, s := range acks {
		want[s] = true
	}
	buf := make([]byte, 1<<16)
	for len(want) > 0 {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return fmt.Errorf("read the nftables answer (%d not acknowledged): %w", len(want), err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return fmt.Errorf("parse the nftables answer: %w", err)
		}
		for _, m := range msgs {
			if m.Header.Type != nlmsgError || len(m.Data) < 4 {
				continue
			}
			code := int32(binary.NativeEndian.Uint32(m.Data[:4]))
			if code != 0 {
				return fmt.Errorf("the kernel refused nftables message %d: %w", m.Header.Seq, syscall.Errno(-code))
			}
			delete(want, m.Header.Seq)
		}
	}
	return nil
}

// ErrNotPermitted reports that the process lacks CAP_NET_ADMIN.
var ErrNotPermitted = errors.New("no CAP_NET_ADMIN: the deployment must grant `cap_add: NET_ADMIN`")
