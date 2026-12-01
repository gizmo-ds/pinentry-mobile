package procinfo

import (
	"bytes"
	"os"
	"strconv"
	"strings"

	"github.com/gizmo-ds/pinentry-mobile/internal/ipc"
)

func Read(pid int) ipc.ProcInfo {
	info := ipc.ProcInfo{PID: pid}
	if pid <= 0 {
		return ipc.ProcInfo{}
	}
	base := "/proc/" + strconv.Itoa(pid)
	if data, err := os.ReadFile(base + "/cmdline"); err == nil {
		info.Command = strings.TrimSpace(string(bytes.ReplaceAll(bytes.TrimRight(data, "\x00"), []byte{0}, []byte(" "))))
	}
	if dir, err := os.Readlink(base + "/cwd"); err == nil {
		info.Directory = dir
	}
	return info
}
