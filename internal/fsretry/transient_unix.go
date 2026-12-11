//go:build !windows

package fsretry

func transient(error) bool { return false }
