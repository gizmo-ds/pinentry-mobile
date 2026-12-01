package web

import (
	_ "embed"
	"strings"
)

//go:embed pair.html
var pairPage string

//go:embed approve.html
var approvePage string

func Pair(boot []byte) string {
	return strings.Replace(pairPage, "__PM_BOOT__", string(boot), 1)
}

func Approve(boot []byte) string {
	return strings.Replace(approvePage, "__PM_BOOT__", string(boot), 1)
}
