package libfido2

/*
#include <fido.h>
#include <stdint.h>
#include <stdlib.h>

extern void *goTransportOpen(char *path);
extern void goTransportClose(void *handle);
extern int goTransportRead(void *handle, unsigned char *buf, size_t len, int ms);
extern int goTransportWrite(void *handle, unsigned char *buf, size_t len);

static void *transport_open(const char *path) {
	return goTransportOpen((char *)path);
}

static void transport_close(void *handle) {
	goTransportClose(handle);
}

static int transport_read(void *handle, unsigned char *buf, size_t len, int ms) {
	return goTransportRead(handle, buf, len, ms);
}

static int transport_write(void *handle, const unsigned char *buf, size_t len) {
	return goTransportWrite(handle, (unsigned char *)buf, len);
}

static int set_transport_io(fido_dev_t *dev) {
	fido_dev_io_t io;
	io.open = transport_open;
	io.close = transport_close;
	io.read = transport_read;
	io.write = transport_write;
	return fido_dev_set_io_functions(dev, &io);
}
*/
import "C"
import (
	"runtime/cgo"
	"sync"
	"time"
	"unsafe"

	"github.com/pkg/errors"
)

// Transport exchanges raw CTAPHID reports with an authenticator.
// It replaces the HID layer of libfido2, e.g. to talk to a simulated device.
type Transport interface {
	// Read returns the next report. A negative timeout blocks.
	Read(timeout time.Duration) ([]byte, error)
	// Write sends one report, without the leading report ID.
	Write(report []byte) error
	Close() error
}

var transports sync.Map

// NewDeviceWithTransport returns a device that uses the transport returned by
// open instead of a HID device. open is called whenever the device is opened.
func NewDeviceWithTransport(path string, open func() (Transport, error)) (*Device, error) {
	if path == "" {
		return nil, errors.Errorf("empty device path")
	}
	if open == nil {
		return nil, errors.Errorf("no transport")
	}
	transports.Store(path, open)
	return &Device{path: path, transport: true}, nil
}

func setTransportIO(dev *C.fido_dev_t) error {
	if cErr := C.set_transport_io(dev); cErr != C.FIDO_OK {
		return errors.Wrap(errFromCode(cErr), "failed to set io functions")
	}
	return nil
}

//export goTransportOpen
func goTransportOpen(path *C.char) unsafe.Pointer {
	open, ok := transports.Load(C.GoString(path))
	if !ok {
		return nil
	}
	t, err := open.(func() (Transport, error))()
	if err != nil {
		logger.Errorf("failed to open transport: %v", err)
		return nil
	}
	box := (*C.uintptr_t)(C.malloc(C.size_t(unsafe.Sizeof(C.uintptr_t(0)))))
	*box = C.uintptr_t(cgo.NewHandle(t))
	return unsafe.Pointer(box)
}

func transportFromHandle(handle unsafe.Pointer) Transport {
	return cgo.Handle(*(*C.uintptr_t)(handle)).Value().(Transport)
}

//export goTransportClose
func goTransportClose(handle unsafe.Pointer) {
	box := (*C.uintptr_t)(handle)
	h := cgo.Handle(*box)
	if err := h.Value().(Transport).Close(); err != nil {
		logger.Errorf("failed to close transport: %v", err)
	}
	h.Delete()
	C.free(handle)
}

//export goTransportRead
func goTransportRead(handle unsafe.Pointer, buf *C.uchar, length C.size_t, ms C.int) C.int {
	timeout := time.Duration(ms) * time.Millisecond
	if ms < 0 {
		timeout = -1
	}
	report, err := transportFromHandle(handle).Read(timeout)
	if err != nil {
		logger.Debugf("transport read: %v", err)
		return -1
	}
	return C.int(copy((*[1 << 20]byte)(unsafe.Pointer(buf))[:int(length):int(length)], report))
}

//export goTransportWrite
func goTransportWrite(handle unsafe.Pointer, buf *C.uchar, length C.size_t) C.int {
	if length < 1 {
		return -1
	}
	report := C.GoBytes(unsafe.Pointer(buf), C.int(length))[1:]
	if err := transportFromHandle(handle).Write(report); err != nil {
		logger.Debugf("transport write: %v", err)
		return -1
	}
	return C.int(length)
}
