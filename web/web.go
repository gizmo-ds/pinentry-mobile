package web

import (
	_ "embed"
	"strings"
)

//go:embed pair.html
var pairPage string

func Pair(boot []byte) string {
	return strings.Replace(pairPage, "__PM_BOOT__", string(boot), 1)
}
