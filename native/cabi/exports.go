// Command cabi builds the native library (c-archive or c-shared) exposing the
// ABI declared in include/wlbox.h. The public symbols live in wlbox.c; the Go
// exports here carry the wlboxgo_ prefix and are not part of the ABI.
package main

/*
#cgo CFLAGS: -I${SRCDIR}/../include -DWLBOX_BUILD
#include <stdlib.h>
#include "bridge.h"
*/
import "C"

import (
	"encoding/json"
	"net/netip"
	"strings"
	"time"
	"unsafe"

	M "github.com/sagernet/sing/common/metadata"

	"github.com/GalaxyBlender/wayline-libbox/native/internal/engine"
	"github.com/GalaxyBlender/wayline-libbox/native/internal/importer"
	"github.com/GalaxyBlender/wayline-libbox/native/internal/status"
	"github.com/GalaxyBlender/wayline-libbox/native/internal/version"
)

const maxConfigSize = 16 << 20

func main() {}

func report(errOut *C.wlbox_error, err error) C.wlbox_status {
	code := status.Classify(err)
	if errOut != nil {
		errOut.code = C.wlbox_status(code)
		errOut.message = C.CString(err.Error())
	}
	return C.wlbox_status(code)
}

func invalid(errOut *C.wlbox_error, message string) C.wlbox_status {
	return report(errOut, status.New(status.InvalidArgument, message))
}

// outcome converts err to the status and message passed to a callback. The
// caller frees the message after the callback returns.
func outcome(err error) (C.wlbox_status, *C.char) {
	if err == nil {
		return C.WLBOX_OK, nil
	}
	return C.wlbox_status(status.Classify(err)), C.CString(err.Error())
}

func freeMessage(message *C.char) {
	if message != nil {
		C.free(unsafe.Pointer(message))
	}
}

func parseAddress(address *C.wlbox_address) (M.Socksaddr, error) {
	if address == nil || address.host == nil {
		return M.Socksaddr{}, status.New(status.InvalidArgument, "address is NULL")
	}
	host := C.GoString(address.host)
	port := uint16(address.port)
	if port == 0 {
		return M.Socksaddr{}, status.New(status.InvalidArgument, "address port is 0")
	}
	switch address.kind {
	case C.WLBOX_ADDRESS_IP:
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return M.Socksaddr{}, status.New(status.InvalidArgument, "address is not an IP literal")
		}
		return M.SocksaddrFrom(ip, port), nil
	case C.WLBOX_ADDRESS_DOMAIN:
		if host == "" || len(host) > 253 || strings.ContainsFunc(host, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
			return M.Socksaddr{}, status.New(status.InvalidArgument, "address is not a valid domain")
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return M.Socksaddr{}, status.New(status.InvalidArgument, "IP literal passed as a domain")
		}
		return M.Socksaddr{Fqdn: host, Port: port}, nil
	default:
		return M.Socksaddr{}, status.New(status.InvalidArgument, "unknown address kind")
	}
}

func timeout(ms C.uint32_t) time.Duration {
	return time.Duration(ms) * time.Millisecond
}

//export wlboxgo_build_info_json
func wlboxgo_build_info_json() *C.char {
	encoded, err := json.Marshal(version.Info(uint32(C.WLBOX_ABI_VERSION)))
	if err != nil {
		panic(err)
	}
	return C.CString(string(encoded))
}

//export wlboxgo_dialer_open
func wlboxgo_dialer_open(config *C.char, length C.size_t, out *C.uint64_t, errOut *C.wlbox_error) C.wlbox_status {
	if out == nil {
		return invalid(errOut, "out is NULL")
	}
	if config == nil || length == 0 || length > maxConfigSize {
		return invalid(errOut, "config must be 1 byte to 16 MiB")
	}
	dialer, err := engine.OpenDialer(C.GoBytes(unsafe.Pointer(config), C.int(length)))
	if err != nil {
		return report(errOut, err)
	}
	*out = C.uint64_t(insertHandle(handles.dialers, dialer))
	return C.WLBOX_OK
}

//export wlboxgo_dialer_outbounds_json
func wlboxgo_dialer_outbounds_json(id C.uint64_t, out **C.char, errOut *C.wlbox_error) C.wlbox_status {
	if out == nil {
		return invalid(errOut, "out is NULL")
	}
	dialer, found := lookupHandle(handles.dialers, uint64(id))
	if !found {
		return report(errOut, status.New(status.InvalidHandle, "unknown dialer"))
	}
	encoded, err := json.Marshal(dialer.Outbounds())
	if err != nil {
		return report(errOut, status.Wrap(status.Internal, "encode outbounds", err))
	}
	*out = C.CString(string(encoded))
	return C.WLBOX_OK
}

//export wlboxgo_dialer_close
func wlboxgo_dialer_close(id C.uint64_t, drainMS C.uint32_t, done C.wlbox_done_cb, user unsafe.Pointer) C.wlbox_status {
	dialer, found := removeHandle(handles.dialers, uint64(id))
	if !found {
		return C.WLBOX_ERR_INVALID_HANDLE
	}
	err := dialer.Close(timeout(drainMS), func(err error) {
		if done == nil {
			return
		}
		code, message := outcome(err)
		C.wlboxgo_invoke_done(done, user, code, message)
		freeMessage(message)
	})
	if err != nil {
		return C.wlbox_status(status.Classify(err))
	}
	return C.WLBOX_OK
}

func connectArgs(id C.uint64_t, tag *C.char, target *C.wlbox_address, callback unsafe.Pointer) (*engine.Dialer, string, M.Socksaddr, error) {
	if tag == nil || callback == nil {
		return nil, "", M.Socksaddr{}, status.New(status.InvalidArgument, "tag and callback are required")
	}
	dest, err := parseAddress(target)
	if err != nil {
		return nil, "", M.Socksaddr{}, err
	}
	dialer, found := lookupHandle(handles.dialers, uint64(id))
	if !found {
		return nil, "", M.Socksaddr{}, status.New(status.InvalidHandle, "unknown dialer")
	}
	return dialer, C.GoString(tag), dest, nil
}

//export wlboxgo_dialer_connect_tcp
func wlboxgo_dialer_connect_tcp(id C.uint64_t, tag *C.char, target *C.wlbox_address, timeoutMS C.uint32_t, cb C.wlbox_tcp_cb, user unsafe.Pointer, outOp *C.wlbox_op, errOut *C.wlbox_error) C.wlbox_status {
	dialer, name, dest, err := connectArgs(id, tag, target, unsafe.Pointer(cb))
	if err != nil {
		return report(errOut, err)
	}
	op, err := dialer.ConnectTCP(name, dest, timeout(timeoutMS), func(stream *engine.Stream, err error) {
		var handle uint64
		if err == nil {
			handle = insertHandle(handles.streams, stream)
		}
		code, message := outcome(err)
		C.wlboxgo_invoke_tcp(cb, user, code, message, C.uint64_t(handle))
		freeMessage(message)
	})
	if err != nil {
		return report(errOut, err)
	}
	if outOp != nil {
		*outOp = C.wlbox_op(op)
	}
	return C.WLBOX_OK
}

//export wlboxgo_dialer_open_udp
func wlboxgo_dialer_open_udp(id C.uint64_t, tag *C.char, target *C.wlbox_address, timeoutMS C.uint32_t, cb C.wlbox_udp_cb, user unsafe.Pointer, outOp *C.wlbox_op, errOut *C.wlbox_error) C.wlbox_status {
	dialer, name, dest, err := connectArgs(id, tag, target, unsafe.Pointer(cb))
	if err != nil {
		return report(errOut, err)
	}
	op, err := dialer.OpenUDP(name, dest, timeout(timeoutMS), func(packet *engine.Packet, err error) {
		var handle uint64
		if err == nil {
			handle = insertHandle(handles.packets, packet)
		}
		code, message := outcome(err)
		C.wlboxgo_invoke_udp(cb, user, code, message, C.uint64_t(handle))
		freeMessage(message)
	})
	if err != nil {
		return report(errOut, err)
	}
	if outOp != nil {
		*outOp = C.wlbox_op(op)
	}
	return C.WLBOX_OK
}

//export wlboxgo_op_cancel
func wlboxgo_op_cancel(op C.wlbox_op) C.wlbox_status {
	if !engine.CancelOp(engine.OpID(op)) {
		return C.WLBOX_ERR_INVALID_HANDLE
	}
	return C.WLBOX_OK
}

func stream(id C.uint64_t) (*engine.Stream, error) {
	s, found := lookupHandle(handles.streams, uint64(id))
	if !found {
		return nil, status.New(status.InvalidHandle, "unknown stream")
	}
	return s, nil
}

//export wlboxgo_tcp_read
func wlboxgo_tcp_read(id C.uint64_t, maxLen C.size_t, cb C.wlbox_read_cb, user unsafe.Pointer, errOut *C.wlbox_error) C.wlbox_status {
	if cb == nil {
		return invalid(errOut, "callback is required")
	}
	s, err := stream(id)
	if err != nil {
		return report(errOut, err)
	}
	if maxLen > engine.MaxReadSize {
		return invalid(errOut, "read size must be between 1 and 65536")
	}
	err = s.Read(int(maxLen), func(data []byte, err error) {
		code, message := outcome(err)
		C.wlboxgo_invoke_read(cb, user, code, message, bytesPointer(data), C.size_t(len(data)))
		freeMessage(message)
	})
	if err != nil {
		return report(errOut, err)
	}
	return C.WLBOX_OK
}

//export wlboxgo_tcp_write
func wlboxgo_tcp_write(id C.uint64_t, data *C.uint8_t, length C.size_t, cb C.wlbox_write_cb, user unsafe.Pointer, errOut *C.wlbox_error) C.wlbox_status {
	if cb == nil || data == nil {
		return invalid(errOut, "data and callback are required")
	}
	if length == 0 || length > maxConfigSize {
		return invalid(errOut, "write size must be between 1 byte and 16 MiB")
	}
	s, err := stream(id)
	if err != nil {
		return report(errOut, err)
	}
	err = s.Write(C.GoBytes(unsafe.Pointer(data), C.int(length)), func(written int, err error) {
		code, message := outcome(err)
		C.wlboxgo_invoke_write(cb, user, code, message, C.size_t(written))
		freeMessage(message)
	})
	if err != nil {
		return report(errOut, err)
	}
	return C.WLBOX_OK
}

//export wlboxgo_tcp_shutdown_write
func wlboxgo_tcp_shutdown_write(id C.uint64_t, cb C.wlbox_done_cb, user unsafe.Pointer, errOut *C.wlbox_error) C.wlbox_status {
	if cb == nil {
		return invalid(errOut, "callback is required")
	}
	s, err := stream(id)
	if err != nil {
		return report(errOut, err)
	}
	err = s.ShutdownWrite(func(err error) {
		code, message := outcome(err)
		C.wlboxgo_invoke_done(cb, user, code, message)
		freeMessage(message)
	})
	if err != nil {
		return report(errOut, err)
	}
	return C.WLBOX_OK
}

//export wlboxgo_tcp_close
func wlboxgo_tcp_close(id C.uint64_t) C.wlbox_status {
	s, found := removeHandle(handles.streams, uint64(id))
	if !found {
		return C.WLBOX_ERR_INVALID_HANDLE
	}
	_ = s.Close()
	return C.WLBOX_OK
}

func packet(id C.uint64_t) (*engine.Packet, error) {
	p, found := lookupHandle(handles.packets, uint64(id))
	if !found {
		return nil, status.New(status.InvalidHandle, "unknown session")
	}
	return p, nil
}

//export wlboxgo_udp_send
func wlboxgo_udp_send(id C.uint64_t, dest *C.wlbox_address, data *C.uint8_t, length C.size_t, cb C.wlbox_write_cb, user unsafe.Pointer, errOut *C.wlbox_error) C.wlbox_status {
	if cb == nil || data == nil {
		return invalid(errOut, "data and callback are required")
	}
	if length == 0 || length > engine.MaxDatagramSize {
		return invalid(errOut, "datagram size must be between 1 and 65535")
	}
	var target *M.Socksaddr
	if dest != nil {
		parsed, err := parseAddress(dest)
		if err != nil {
			return report(errOut, err)
		}
		target = &parsed
	}
	p, err := packet(id)
	if err != nil {
		return report(errOut, err)
	}
	err = p.Send(target, C.GoBytes(unsafe.Pointer(data), C.int(length)), func(written int, err error) {
		code, message := outcome(err)
		C.wlboxgo_invoke_write(cb, user, code, message, C.size_t(written))
		freeMessage(message)
	})
	if err != nil {
		return report(errOut, err)
	}
	return C.WLBOX_OK
}

//export wlboxgo_udp_recv
func wlboxgo_udp_recv(id C.uint64_t, maxLen C.size_t, cb C.wlbox_recv_cb, user unsafe.Pointer, errOut *C.wlbox_error) C.wlbox_status {
	if cb == nil {
		return invalid(errOut, "callback is required")
	}
	if maxLen > engine.MaxDatagramSize {
		return invalid(errOut, "receive size must be between 1 and 65535")
	}
	p, err := packet(id)
	if err != nil {
		return report(errOut, err)
	}
	err = p.Recv(int(maxLen), func(data []byte, from M.Socksaddr, err error) {
		code, message := outcome(err)
		defer freeMessage(message)
		if err != nil {
			C.wlboxgo_invoke_recv(cb, user, code, message, nil, 0, nil)
			return
		}
		var source C.wlbox_address
		source.port = C.uint16_t(from.Port)
		if from.IsFqdn() {
			source.kind = C.WLBOX_ADDRESS_DOMAIN
			source.host = C.CString(from.Fqdn)
		} else {
			source.kind = C.WLBOX_ADDRESS_IP
			source.host = C.CString(from.Addr.Unmap().String())
		}
		defer C.free(unsafe.Pointer(source.host))
		C.wlboxgo_invoke_recv(cb, user, code, message, bytesPointer(data), C.size_t(len(data)), &source)
	})
	if err != nil {
		return report(errOut, err)
	}
	return C.WLBOX_OK
}

//export wlboxgo_udp_close
func wlboxgo_udp_close(id C.uint64_t) C.wlbox_status {
	p, found := removeHandle(handles.packets, uint64(id))
	if !found {
		return C.WLBOX_ERR_INVALID_HANDLE
	}
	_ = p.Close()
	return C.WLBOX_OK
}

//export wlboxgo_import_parse
func wlboxgo_import_parse(content *C.char, length C.size_t, out **C.char, errOut *C.wlbox_error) C.wlbox_status {
	if out == nil {
		return invalid(errOut, "out is NULL")
	}
	if content == nil || length == 0 || length > maxConfigSize {
		return invalid(errOut, "content must be 1 byte to 16 MiB")
	}
	result, err := importer.Parse(C.GoBytes(unsafe.Pointer(content), C.int(length)))
	if err != nil {
		return report(errOut, err)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return report(errOut, status.Wrap(status.Internal, "encode import result", err))
	}
	*out = C.CString(string(encoded))
	return C.WLBOX_OK
}

// bytesPointer passes Go memory to C for the duration of a call; the slice
// holds no Go pointers, as cgo requires.
func bytesPointer(data []byte) *C.uint8_t {
	if len(data) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&data[0]))
}
