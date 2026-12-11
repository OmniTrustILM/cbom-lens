package bundledopenssl

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestWindowsExtractUsesProtectedDirectoryACL(t *testing.T) {
	root, user := testWindowsDirectory(t, "(A;OICIIO;GRGWGX;;;WD)")
	testWindowsTemp(t, root)
	path, cleanup, err := extract([]byte("helper"), []byte("license"))
	require.NoError(t, err)
	t.Cleanup(cleanup)
	dir := filepath.Dir(path)
	for _, entry := range []string{dir, path, filepath.Join(dir, "LICENSE-OpenSSL.txt")} {
		sd, err := windows.GetNamedSecurityInfo(entry, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		require.NoError(t, err)
		owner, _, err := sd.Owner()
		require.NoError(t, err)
		if entry == dir {
			require.True(t, owner.Equals(user), "unexpected helper directory owner")
			control, _, err := sd.Control()
			require.NoError(t, err)
			require.NotZero(t, control&windows.SE_DACL_PROTECTED, "helper directory DACL must be protected")
		} else {
			// Files inherit the DACL and use the token's default owner.
			require.True(t, owner.Equals(user) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid),
				"unexpected owner for %s", filepath.Base(entry))
		}
		acl, _, err := sd.DACL()
		require.NoError(t, err)
		require.NotNil(t, acl)
		require.EqualValues(t, 1, acl.AceCount)
		var ace *windows.ACCESS_ALLOWED_ACE
		require.NoError(t, windows.GetAce(acl, 0, &ace))
		require.EqualValues(t, windows.ACCESS_ALLOWED_ACE_TYPE, ace.Header.AceType)
		require.True(t, (*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(user))
	}
	cleanup()
	_, err = os.Stat(dir)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestWindowsExtractRejectsUnsafeTempPath(t *testing.T) {
	for _, test := range []struct {
		name      string
		grant     string
		immediate bool
	}{
		{"ancestor can delete children", "0x40", false},
		{"ancestor ownership can be changed", "WO", false},
		{"ancestor DACL can be changed", "WD", false},
		{"temp directory reparse attributes can be changed", "0x100", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root, user := testWindowsDirectory(t, "(A;;"+test.grant+";;;WD)")
			if !test.immediate {
				root = filepath.Join(root, "owned-temp")
				makeTestWindowsDir(t, root, user, "")
			}
			testWindowsTemp(t, root)
			path, cleanup, err := extract([]byte("helper"), []byte("license"))
			if cleanup != nil {
				t.Cleanup(cleanup)
			}
			require.ErrorContains(t, err, "unsafe Windows temporary directory")
			require.Empty(t, path)
			require.Nil(t, cleanup)
			entries, err := os.ReadDir(root)
			require.NoError(t, err)
			require.Empty(t, entries)
		})
	}
}

func TestWindowsExtractRequiresSameDirectoryIdentity(t *testing.T) {
	original, user := testWindowsDirectory(t, "")
	other, _ := testWindowsDirectory(t, "")
	h, err := openWindowsDirectory(original, windows.FILE_FLAG_BACKUP_SEMANTICS)
	require.NoError(t, err)
	t.Cleanup(func() { _ = windows.CloseHandle(h) })
	path, err := createHelperInCheckedWindowsPath(other, h, user)
	require.ErrorContains(t, err, "directory identity changed during validation")
	require.Empty(t, path)
}

func testWindowsDirectory(t *testing.T, extraACE string) (string, *windows.SID) {
	t.Helper()
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	dir := filepath.Join(t.TempDir(), "owned")
	makeTestWindowsDir(t, dir, tokenUser.User.Sid, extraACE)
	return dir, tokenUser.User.Sid
}

func makeTestWindowsDir(t *testing.T, dir string, owner *windows.SID, extraACE string) {
	t.Helper()
	sid := owner.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;OICI;FA;;;" + sid + ")" + extraACE)
	require.NoError(t, err)
	attrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, err := windows.UTF16PtrFromString(dir)
	require.NoError(t, err)
	require.NoError(t, windows.CreateDirectory(name, &attrs))
}

func testWindowsTemp(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{"TEMP", "TMP", "SystemTemp"} {
		t.Setenv(name, dir)
	}
}
