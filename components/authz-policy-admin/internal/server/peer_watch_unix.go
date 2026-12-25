// Copyright 2024-2026 Netcracker Technology Corporation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build unix

package server

import (
	"net"
	"sync/atomic"
	"syscall"
	"time"
)

// watchPeerDisconnect monitors conn for TCP peer closure (FIN or RST) while
// a long-poll handler holds the connection idle (ADR-0110 R11). It uses Go's
// netpoller via syscall.RawConn.Read with MSG_PEEK so zero bytes are consumed
// from pipelined requests and idle polls consume no CPU.
//
// Callers must invoke stop before returning control of conn to fasthttp so
// the watcher goroutine has exited and the connection's read deadline is
// cleared before keep-alive reuse.
func watchPeerDisconnect(conn net.Conn) (<-chan struct{}, func()) {
	if conn == nil {
		return nil, func() {}
	}
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return nil, func() {}
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return nil, func() {}
	}

	peerClosed := make(chan struct{})
	done := make(chan struct{})
	var stopping atomic.Bool

	go func() {
		defer close(done)
		var disconnected bool
		var buf [1]byte
		_ = rc.Read(func(fd uintptr) bool {
			if stopping.Load() {
				return true
			}
			n, _, recvErr := syscall.Recvfrom(int(fd), buf[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
			if recvErr == nil {
				if n == 0 {
					disconnected = true
				}
				return true
			}
			if recvErr == syscall.EAGAIN || recvErr == syscall.EWOULDBLOCK || recvErr == syscall.EINTR {
				return false
			}
			disconnected = true
			return true
		})
		if disconnected && !stopping.Load() {
			close(peerClosed)
		}
	}()

	stop := func() {
		if !stopping.CompareAndSwap(false, true) {
			<-done
			return
		}
		_ = conn.SetReadDeadline(time.Now())
		<-done
		_ = conn.SetReadDeadline(time.Time{})
	}
	return peerClosed, stop
}
