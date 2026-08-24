BINARY  := fdrop
PLATFORM := linux/amd64

.PHONY: help
help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

.PHONY: build
build: ## Build the binary for this machine
	go build -trimpath -ldflags="-s -w" -o $(BINARY) .

.PHONY: release
release: ## Cross-compile for linux/amd64
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		go build -trimpath -ldflags="-s -w" -o dist/$(BINARY)-linux-amd64 .

.PHONY: test
test: ## Run the test suite
	go test ./...

.PHONY: race
race: ## Run the test suite under the race detector
	go test -race ./...

.PHONY: check
check: ## Format check, vet, and test
	gofmt -l . | tee /dev/stderr | (! read)
	go vet ./...
	go test ./...

.PHONY: run
run: ## Run locally against ./data with a localhost base URL
	FDROP_BASE_URL=http://localhost:8080 \
	FDROP_DATA_DIR=./data \
	FDROP_TRUST_PROXY=false \
	go run .

.PHONY: image
image: ## Build the container image
	docker build --platform $(PLATFORM) -t $(BINARY):latest .

.PHONY: clean
clean: ## Remove build output
	rm -rf $(BINARY) dist/
