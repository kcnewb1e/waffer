.PHONY: build-all test run-master

build-all:
	mkdir -p dist
	CGO_ENABLED=0 go build -ldflags="-s -w" -o dist/waffer-master ./cmd/master
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o dist/waffer-agent-linux-amd64 ./cmd/agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o dist/waffer-agent-linux-arm64 ./cmd/agent
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -ldflags="-s -w" -o dist/waffer-agent-darwin-amd64 ./cmd/agent
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w" -o dist/waffer-agent-darwin-arm64 ./cmd/agent
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o dist/waffer-agent-windows-amd64.exe ./cmd/agent
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -ldflags="-s -w" -o dist/waffer-agent-windows-arm64.exe ./cmd/agent

test:
	go test -v ./...

run-master: build-all
	./dist/waffer-master -listen :9090 -data ./data -downloads ./dist
