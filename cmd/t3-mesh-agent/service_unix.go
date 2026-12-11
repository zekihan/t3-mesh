//go:build !windows

package main

import "errors"

var errNoServiceManager = errors.New("--service is only supported on Windows")

func stoppedOnPurpose(string) (bool, error) { return false, errNoServiceManager }
