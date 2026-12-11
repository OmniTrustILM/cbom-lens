package bundledopenssl

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	fileDeleteChild     = 0x40
	trustedInstallerSID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
)

func createHelperDirectory() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	configured := os.TempDir()
	if !filepath.IsAbs(configured) {
		return "", errors.New("unsafe Windows temporary directory: expected an absolute path")
	}
	h, err := openWindowsDirectory(configured, windows.FILE_FLAG_BACKUP_SEMANTICS)
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	root, err := windowsTempPath(h)
	if err != nil {
		return "", err
	}
	return createHelperInCheckedWindowsPath(root, h, user.User.Sid)
}

func createHelperInCheckedWindowsPath(root string, original windows.Handle, user *windows.SID) (string, error) {
	var chain []string
	for dir := root; ; dir = filepath.Dir(dir) {
		chain = append(chain, dir)
		if filepath.Dir(dir) == dir {
			break
		}
	}
	var checkedRoot windows.Handle
	for i := len(chain) - 1; i >= 0; i-- {
		dir, err := openWindowsDirectory(chain[i], windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT)
		if err != nil {
			return "", err
		}
		// Keep the verified directory entries open without delete sharing until creation.
		defer func() { _ = windows.CloseHandle(dir) }()
		if err := checkWindowsTempDirectory(dir, user, i == 0); err != nil {
			return "", fmt.Errorf("unsafe Windows temporary directory: %w", err)
		}
		checkedRoot = dir
	}
	if err := requireSameWindowsDirectory(original, checkedRoot); err != nil {
		return "", err
	}
	return createWindowsHelperDirectory(root, user)
}

func requireSameWindowsDirectory(original, checked windows.Handle) error {
	type fileIDInfo struct {
		volume uint64
		id     [16]byte
	}
	var initial, actual fileIDInfo
	for _, entry := range []struct {
		handle windows.Handle
		id     *fileIDInfo
	}{{original, &initial}, {checked, &actual}} {
		if err := windows.GetFileInformationByHandleEx(entry.handle, windows.FileIdInfo,
			(*byte)(unsafe.Pointer(entry.id)), uint32(unsafe.Sizeof(initial))); err != nil {
			return err
		}
	}
	if initial != actual {
		return errors.New("unsafe Windows temporary directory: directory identity changed during validation")
	}
	return nil
}

func openWindowsDirectory(path string, flags uint32) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, flags, 0)
}

func windowsTempPath(handle windows.Handle) (string, error) {
	var flags uint32
	if err := windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, &flags, nil, 0); err != nil {
		return "", err
	}
	if flags&windows.FILE_PERSISTENT_ACLS == 0 {
		return "", errors.New("unsafe Windows temporary directory: volume does not support persistent ACLs")
	}
	// Resolve to the real path so creation and execution use the verified directory chain.
	buf := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(handle, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", err
	}
	if n == 0 || n >= uint32(len(buf)) {
		return "", errors.New("unsafe Windows temporary directory: could not resolve the local path")
	}
	path := windows.UTF16ToString(buf[:n])
	volume := filepath.VolumeName(strings.TrimPrefix(path, `\\?\`))
	if len(volume) != 2 || volume[1] != ':' {
		return "", errors.New("unsafe Windows temporary directory: expected a local volume")
	}
	drive, err := windows.UTF16PtrFromString(volume + `\`)
	if err != nil || windows.GetDriveType(drive) != windows.DRIVE_FIXED {
		return "", errors.New("unsafe Windows temporary directory: expected a fixed local volume")
	}
	return path, nil
}

func checkWindowsTempDirectory(handle windows.Handle, user *windows.SID, root bool) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("expected a regular directory")
	}
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !trustedWindowsPrincipal(owner, user) {
		return errors.New("directory owner is not trusted")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return errors.New("directory has no restrictive DACL")
	}
	// FILE_DELETE_CHILD on a parent grants deletion independently of the child DACL.
	mutating := windows.ACCESS_MASK(fileDeleteChild | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_ALL)
	if root {
		// Changing an empty directory into a reparse point also changes name resolution.
		mutating |= windows.FILE_WRITE_DATA | windows.FILE_WRITE_ATTRIBUTES | windows.GENERIC_WRITE
	}
	return checkWindowsMutationGrants(dacl, user, mutating)
}

func checkWindowsMutationGrants(dacl *windows.ACL, user *windows.SID, mutating windows.ACCESS_MASK) error {
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("directory has an unsupported effective ACE")
		}
		if ace.Mask&mutating != 0 && !trustedWindowsPrincipal((*windows.SID)(unsafe.Pointer(&ace.SidStart)), user) {
			return errors.New("directory DACL grants untrusted mutation rights")
		}
	}
	return nil
}

func trustedWindowsPrincipal(sid, user *windows.SID) bool {
	return sid != nil && (sid.Equals(user) || sid.IsWellKnown(windows.WinLocalSystemSid) ||
		sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.String() == trustedInstallerSID)
}

func createWindowsHelperDirectory(root string, user *windows.SID) (string, error) {
	sid := user.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;OICI;FA;;;" + sid + ")")
	if err != nil {
		return "", err
	}
	attrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	for range 8 {
		path := filepath.Join(root, "cbom-lens-openssl-"+rand.Text())
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return "", err
		}
		err = windows.CreateDirectory(name, &attrs)
		if err == nil {
			return path, nil
		}
		if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return "", err
		}
	}
	return "", errors.New("could not allocate a unique OpenSSL helper directory")
}
