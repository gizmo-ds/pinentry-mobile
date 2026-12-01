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

// LookupEnv returns the requested variables from /proc/<pid>/environ. It returns
// an empty map when the file is unreadable (e.g. different UID or non-dumpable process).
func LookupEnv(pid int, keys ...string) map[string]string {
	found := make(map[string]string)
	if pid <= 0 {
		return found
	}
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ")
	if err != nil {
		return found
	}
	for _, entry := range bytes.Split(data, []byte{0}) {
		name, value, ok := strings.Cut(string(entry), "=")
		if !ok {
			continue
		}
		for _, key := range keys {
			if name == key {
				found[key] = value
			}
		}
	}
	return found
}
