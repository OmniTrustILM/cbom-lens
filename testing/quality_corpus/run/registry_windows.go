package main

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var regDeleteKeyEx = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegDeleteKeyExW")

func registryHostProblem() string {
	if windows.NewLazySystemDLL("ntdll.dll").NewProc("wine_get_version").Find() == nil {
		return "native Windows is required (runner host is Wine)"
	}
	return ""
}

func plantRegistryValue(leaf string, data []byte) (func() error, error) {
	if err := regDeleteKeyEx.Find(); err != nil {
		return nil, fmt.Errorf("load exact-view Registry cleanup: %w", err)
	}
	parent, err := registry.OpenKey(registry.CURRENT_USER, registryParent, registry.CREATE_SUB_KEY|registry.WOW64_64KEY)
	if err != nil {
		return nil, fmt.Errorf("open HKCU Software for disposable key creation: %w", err)
	}
	defer func() { _ = parent.Close() }()
	key, exists, err := registry.CreateKey(parent, leaf, registry.SET_VALUE|registry.READ|windows.DELETE|registry.WOW64_64KEY)
	if err != nil {
		return nil, fmt.Errorf("create disposable Registry key: %w", err)
	}
	if exists {
		return nil, errors.Join(fmt.Errorf("disposable Registry key already exists"), key.Close())
	}
	remove := func() error { return removeRegistryKey(registryParent + `\` + leaf) }
	if err := errors.Join(key.SetBinaryValue(registryValue, data), key.Close()); err != nil {
		return remove, fmt.Errorf("plant disposable REG_BINARY value: %w", err)
	}
	return remove, nil
}

func readRegistryValue(path string) ([]byte, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return nil, fmt.Errorf("reopen disposable Registry key: %w", err)
	}
	data, kind, err := key.GetBinaryValue(registryValue)
	if err := errors.Join(err, key.Close()); err != nil {
		return nil, fmt.Errorf("read planted Registry value: %w", err)
	}
	if kind != registry.BINARY {
		return nil, fmt.Errorf("planted Registry value is not REG_BINARY")
	}
	return data, nil
}

func removeRegistryKey(path string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	// RegDeleteKeyEx returns the Registry error code directly and takes an explicit WOW64 view.
	status, _, _ := regDeleteKeyEx.Call(uintptr(registry.CURRENT_USER), uintptr(unsafe.Pointer(name)), registry.WOW64_64KEY, 0)
	runtime.KeepAlive(name)
	if status != 0 && !errors.Is(windows.Errno(status), registry.ErrNotExist) {
		return fmt.Errorf("delete disposable Registry key: %w", windows.Errno(status))
	}
	key, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err == nil {
		return errors.Join(fmt.Errorf("disposable Registry key still exists"), key.Close())
	}
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return fmt.Errorf("verify disposable Registry key absence: %w", err)
}
