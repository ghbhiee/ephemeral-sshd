//go:build !windows

package main

func maybeOpenFirewall(port int) bool {
	return false
}

func cleanupFirewall(port int) {}
