package main

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// stoppedOnPurpose reports whether the service is stopped with exit code 0: by
// a stop request or by being disabled, never by a crash or a failed start, which
// leave a non-zero code while the recovery actions restart it.
func stoppedOnPurpose(name string) (bool, error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, fmt.Errorf("connect to the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(manager) //nolint:errcheck // read-only handle

	serviceName, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false, fmt.Errorf("service name %q: %w", name, err)
	}

	service, err := windows.OpenService(manager, serviceName, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false, fmt.Errorf("open service %s: %w", name, err)
	}
	defer windows.CloseServiceHandle(service) //nolint:errcheck // read-only handle

	var status windows.SERVICE_STATUS

	err = windows.QueryServiceStatus(service, &status)
	if err != nil {
		return false, fmt.Errorf("query service %s: %w", name, err)
	}

	return status.CurrentState == windows.SERVICE_STOPPED &&
		status.Win32ExitCode == uint32(windows.NO_ERROR), nil
}
