PREFIX ?= $(HOME)/.local

build: kp kp-se

kp: *.go go.mod go.sum
	go build -o kp .

kp-se: se/main.swift
	swiftc -O -o kp-se se/main.swift

test: kp-se
	go test ./...

install: test build
	install -m 0755 kp kp-se $(PREFIX)/bin/

lint:
	golangci-lint run ./...
	go vet ./...

.PHONY: build test install lint
