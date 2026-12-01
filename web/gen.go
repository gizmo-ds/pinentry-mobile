//go:build ignore

package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/gizmo-ds/pinentry-mobile/web/internal/minify"
)

func main() {
	if err := os.MkdirAll("dist", 0o755); err != nil {
		fatalf("create dist dir: %v", err)
	}
	for _, name := range []string{"pair.html", "approve.html"} {
		src, err := os.ReadFile(filepath.Join("src", name))
		if err != nil {
			fatalf("read src/%s: %v", name, err)
		}
		out, err := minify.HTML(string(src))
		if err != nil {
			fatalf("minify src/%s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join("dist", name), []byte(out), 0o644); err != nil {
			fatalf("write dist/%s: %v", name, err)
		}
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
