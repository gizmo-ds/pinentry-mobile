package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/skip2/go-qrcode"
)

type imageProtocol int

const (
	imageNone imageProtocol = iota
	imageKitty
	imageITerm2
)

const kittyChunkSize = 4096

func detectImageProtocol(w io.Writer, getenv func(string) string) imageProtocol {
	file, ok := w.(*os.File)
	if !ok {
		return imageNone
	}
	info, err := file.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return imageNone
	}
	return detectImageProtocolFromEnv(getenv)
}

func detectImageProtocolFromEnv(getenv func(string) string) imageProtocol {
	if getenv("TMUX") != "" || getenv("STY") != "" {
		return imageNone
	}
	if getenv("KITTY_WINDOW_ID") != "" || getenv("GHOSTTY_RESOURCES_DIR") != "" ||
		getenv("WEZTERM_EXECUTABLE") != "" || getenv("KONSOLE_VERSION") != "" {
		return imageKitty
	}
	switch getenv("TERM") {
	case "xterm-kitty", "xterm-ghostty", "wezterm":
		return imageKitty
	}
	switch strings.ToLower(getenv("TERM_PROGRAM")) {
	case "ghostty", "wezterm", "kitty", "warpterminal":
		return imageKitty
	case "iterm.app", "tabby", "mintty":
		return imageITerm2
	}
	return imageNone
}

func renderQR(w io.Writer, qr *qrcode.QRCode, proto imageProtocol) error {
	if proto == imageKitty || proto == imageITerm2 {
		png, err := qr.PNG(256)
		if err != nil {
			return err
		}
		if proto == imageKitty {
			return writeKittyImage(w, png)
		}
		return writeITerm2Image(w, png)
	}
	_, err := io.WriteString(w, qr.ToSmallString(false))
	return err
}

func writeKittyImage(w io.Writer, png []byte) error {
	encoded := base64.StdEncoding.EncodeToString(png)
	if len(encoded) <= kittyChunkSize {
		_, err := fmt.Fprintf(w, "\x1b_Ga=T,f=100,q=2;%s\x1b\\\n", encoded)
		return err
	}
	for offset := 0; offset < len(encoded); offset += kittyChunkSize {
		end := offset + kittyChunkSize
		more := 1
		if end >= len(encoded) {
			end = len(encoded)
			more = 0
		}
		chunk := encoded[offset:end]
		var err error
		switch {
		case offset == 0:
			_, err = fmt.Fprintf(w, "\x1b_Ga=T,f=100,q=2,m=%d;%s\x1b\\", more, chunk)
		case more == 0:
			_, err = fmt.Fprintf(w, "\x1b_Gm=0;%s\x1b\\\n", chunk)
		default:
			_, err = fmt.Fprintf(w, "\x1b_Gm=%d;%s\x1b\\", more, chunk)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func writeITerm2Image(w io.Writer, png []byte) error {
	encoded := base64.StdEncoding.EncodeToString(png)
	_, err := fmt.Fprintf(w, "\x1b]1337;File=inline=1;size=%d:%s\x07\n", len(png), encoded)
	return err
}
