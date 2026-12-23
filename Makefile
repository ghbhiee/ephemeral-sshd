.PHONY: all windows darwin linux clean

LDFLAGS := -s -w

all: windows darwin linux

windows:
	@mkdir -p dist
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/ephemeral-sshd-windows-amd64.exe .

darwin:
	@mkdir -p dist
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/ephemeral-sshd-darwin-arm64 .
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/ephemeral-sshd-darwin-amd64 .

linux:
	@mkdir -p dist
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/ephemeral-sshd-linux-amd64 .

clean:
	rm -rf dist ephemeral-sshd ephemeral-sshd.exe *.hostkey
