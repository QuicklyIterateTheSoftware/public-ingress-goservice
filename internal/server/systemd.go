package server

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const sdListenFdsStart = 3

// SystemdListeners adopts TCP listeners passed by systemd socket activation
// (LISTEN_PID, LISTEN_FDS, optional LISTEN_FDNAMES) and matches them by local
// TCP port to ports, returning them in the exact order of ports.
//
// When LISTEN_FDS is unset, it returns (nil, false, nil) so the caller can fall
// back to Listen. When LISTEN_FDS is set, it always unsets LISTEN_* in the
// environment, marks adopted descriptors CloseOnExec, and fails closed if
// LISTEN_PID does not match this process, if any requested port is missing, or
// if unexpected/duplicate descriptors are passed.
func SystemdListeners(ports ...string) ([]net.Listener, bool, error) {
	listenFDS := os.Getenv("LISTEN_FDS")
	if listenFDS == "" {
		return nil, false, nil
	}
	listenPID := os.Getenv("LISTEN_PID")
	listenFDNames := os.Getenv("LISTEN_FDNAMES")
	_ = os.Unsetenv("LISTEN_PID")
	_ = os.Unsetenv("LISTEN_FDS")
	_ = os.Unsetenv("LISTEN_FDNAMES")

	return adoptListeners(os.Getpid(), listenPID, listenFDS, listenFDNames, openSystemdFD, ports...)
}

func openSystemdFD(fd uintptr, name string) (net.Listener, error) {
	syscall.CloseOnExec(int(fd))
	if name == "" {
		name = fmt.Sprintf("systemd-fd-%d", fd)
	}
	f := os.NewFile(fd, name)
	if f == nil {
		return nil, fmt.Errorf("systemd socket activation: invalid file descriptor %d", fd)
	}
	defer f.Close()
	ln, err := net.FileListener(f)
	if err != nil {
		return nil, fmt.Errorf("systemd socket activation: fd %d (%s): %w", fd, name, err)
	}
	return ln, nil
}

func adoptListeners(
	pid int,
	listenPID, listenFDS, listenFDNames string,
	openFD func(fd uintptr, name string) (net.Listener, error),
	ports ...string,
) ([]net.Listener, bool, error) {
	if listenFDS == "" {
		return nil, false, nil
	}
	gotPID, err := strconv.Atoi(listenPID)
	if err != nil || gotPID != pid {
		return nil, true, fmt.Errorf("systemd socket activation: LISTEN_PID=%q does not match current pid %d", listenPID, pid)
	}
	nfds, err := strconv.Atoi(listenFDS)
	if err != nil || nfds < 1 {
		return nil, true, fmt.Errorf("systemd socket activation: invalid LISTEN_FDS=%q", listenFDS)
	}

	var names []string
	if listenFDNames != "" {
		names = strings.Split(listenFDNames, ":")
	}

	wantIndex := make(map[string]int, len(ports))
	for i, p := range ports {
		wantIndex[p] = i
	}

	matched := make([]net.Listener, len(ports))
	var opened []net.Listener
	closeAll := func() {
		for _, ln := range opened {
			_ = ln.Close()
		}
	}

	for i := 0; i < nfds; i++ {
		fd := uintptr(sdListenFdsStart + i)
		name := ""
		if i < len(names) {
			name = names[i]
		}
		ln, err := openFD(fd, name)
		if err != nil {
			closeAll()
			return nil, true, err
		}
		opened = append(opened, ln)

		tcpAddr, ok := ln.Addr().(*net.TCPAddr)
		if !ok {
			closeAll()
			return nil, true, fmt.Errorf("systemd socket activation: fd %d (%s) is %T, expected TCP listener", fd, ln.Addr(), ln.Addr())
		}
		portStr := strconv.Itoa(tcpAddr.Port)
		idx, wanted := wantIndex[portStr]
		if !wanted {
			closeAll()
			return nil, true, fmt.Errorf("systemd socket activation: unexpected listener on TCP port %s (want %v)", portStr, ports)
		}
		if matched[idx] != nil {
			closeAll()
			return nil, true, fmt.Errorf("systemd socket activation: duplicate listener on TCP port %s", portStr)
		}
		matched[idx] = ln
	}

	for i, p := range ports {
		if matched[i] == nil {
			closeAll()
			return nil, true, fmt.Errorf("systemd socket activation: missing listener for TCP port %s", p)
		}
	}
	return matched, true, nil
}
