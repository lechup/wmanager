// Package winagent is wmanager-agent's Windows side: its folder, readable and writable by SYSTEM and the
// administrators only, the computer's key in the TPM, and the service.
package winagent

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// folderSDDL is the agent's folder's security: owned by the administrators, SYSTEM and the administrators only,
// inherited by everything in it, nothing inherited from above.
const folderSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// rootSDDL is the security of the folders on the way (C:\ProgramData\wmanager and its state folder) when the agent
// makes them, as wmanager's scripts make them (Initialize-WmRoot): owned by the administrators, written by SYSTEM
// and them only, read by the users.
const rootSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"

// writeRights are the rights that change a folder or what is in it (the last ones as numbers, which x/sys doesn't
// name: delete child, delete, write the access list, take the owner).
const writeRights = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA |
	windows.FILE_WRITE_ATTRIBUTES | windows.GENERIC_WRITE | windows.GENERIC_ALL | 0x40 | 0x10000 | 0x40000 | 0x80000

// Root is wmanager's folder: C:\ProgramData\wmanager, the payload's and the agent's (v1.3, 26c: uninstall empties it).
func Root() (string, error) {
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", fmt.Errorf("ProgramData: %w", err)
	}
	return filepath.Join(pd, "wmanager"), nil
}

// Folder is the agent's folder: C:\ProgramData\wmanager\state\agent.
func Folder() (string, error) {
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", fmt.Errorf("ProgramData: %w", err)
	}
	return filepath.Join(pd, "wmanager", "state", "agent"), nil
}

// ManagedFolder is the verified copy's folder: C:\ProgramData\wmanager\state\managed, where today's payload keeps
// its verified copy too (docs/state.md, "On the computer").
func ManagedFolder() (string, error) {
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", fmt.Errorf("ProgramData: %w", err)
	}
	return filepath.Join(pd, "wmanager", "state", "managed"), nil
}

// InventoryFile is where the payload writes the computer's daily inventory:
// C:\ProgramData\wmanager\state\inventory.json.
func InventoryFile() (string, error) {
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", fmt.Errorf("ProgramData: %w", err)
	}
	return filepath.Join(pd, "wmanager", "state", "inventory.json"), nil
}

// LogOutbox is where the payload leaves its runs' lines for the agent to give the server:
// C:\ProgramData\wmanager\logs\outbox.
func LogOutbox() (string, error) {
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", fmt.Errorf("ProgramData: %w", err)
	}
	return filepath.Join(pd, "wmanager", "logs", "outbox"), nil
}

// CheckCopy checks the verified copy's folder and its state before its view is given: neither a link, each owned
// by SYSTEM or the administrators, and only they may change them. Its files are checked against their hashes by
// what reads them.
func CheckCopy(managed string) error {
	if err := checkOne(managed); err != nil {
		return err
	}
	return checkOne(filepath.Join(managed, "state.json"))
}

// ErrFolder is a folder that isn't SYSTEM's and the administrators' only, or isn't a folder of its own (a junction,
// a link): the agent trusts nothing in it.
var ErrFolder = errors.New("the agent's folder is not SYSTEM's and the administrators' only")

// EnsureFolder makes the agent's folder, each folder on the way to it under ProgramData as needed, each made with
// its security at once (no user can put anything in it first). A folder on the way that is a link (a junction a
// user could have made, to send SYSTEM's writes elsewhere), owned by someone else than SYSTEM, the administrators
// or TrustedInstaller, or that lets anyone else change it, is refused. A folder of the agent that exists already is
// emptied first unless it, and all in it, is SYSTEM's and the administrators' only.
func EnsureFolder(dir string) error {
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return fmt.Errorf("ProgramData: %w", err)
	}
	return ensureUnder(pd, dir)
}

func ensureUnder(pd, dir string) error {
	rel, err := filepath.Rel(pd, dir)
	if err != nil || rel == "." || rel == ".." || filepath.IsAbs(rel) || len(rel) > 2 && rel[:3] == `..\` {
		return fmt.Errorf("%s is not under %s", dir, pd)
	}
	cur := pd
	parts := splitPath(rel)
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		sddl := rootSDDL
		if i == len(parts)-1 {
			sddl = folderSDDL
		}
		made, err := mkdirSecured(cur, sddl)
		if err != nil {
			return err
		}
		if err := notLink(cur); err != nil {
			return err
		}
		if !made {
			if err := ownedByAdmins(cur, true); err != nil {
				return err
			}
			if err := othersCantChange(cur); err != nil {
				return err
			}
		}
	}
	// What a folder of the agent holds is kept when it and all in it are SYSTEM's and the administrators' only (an
	// enrollment whose answer was lost left its key's record there); else nothing in it is trusted, and it is
	// emptied
	if CheckFolder(dir) != nil {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			p := filepath.Join(dir, e.Name())
			if err := notLink(p); err != nil {
				return err
			}
			if err := os.RemoveAll(p); err != nil {
				return err
			}
		}
	}
	return Secure(dir)
}

// mkdirSecured makes a folder with its security given at once, saying whether it made it (false: it was there).
func mkdirSecured(p, sddl string) (bool, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return false, err
	}
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return false, err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	switch err := windows.CreateDirectory(name, sa); {
	case err == nil:
		return true, nil
	case errors.Is(err, windows.ERROR_ALREADY_EXISTS):
		return false, nil
	default:
		return false, fmt.Errorf("making %s: %w", p, err)
	}
}

// othersCantChange refuses a folder on the way that lets anyone but SYSTEM, the administrators, TrustedInstaller
// (or the owner of what a user makes in it, CREATOR OWNER) change it or what is in it.
func othersCantChange(p string) error {
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	return othersCantChangeIn(sd, p)
}

// othersCantChangeIn is othersCantChange for a security descriptor read (of the path p).
func othersCantChangeIn(sd *windows.SECURITY_DESCRIPTOR, p string) error {
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("%w: %s lets everyone in", ErrFolder, p)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue // takes away only
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return fmt.Errorf("%w: %s has an access entry of kind %d", ErrFolder, p, ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.Equals(systemSID) || sid.Equals(adminsSID) || sid.Equals(installerID) || sid.Equals(creatorOwner) {
			continue
		}
		if ace.Mask&writeRights != 0 {
			return fmt.Errorf("%w: %s lets %s change it (fix its security as wmanager's scripts set it, or remove it)",
				ErrFolder, p, sid.String())
		}
	}
	return nil
}

// AgentFiles are the files an enrollment writes in the agent's folder.
var AgentFiles = []string{"identity.json", "held.json", KeyFile}

// OwnFiles makes the administrators the owner of the agent's own files in the folder (AgentFiles, those that are
// there): what an enrollment wrote is owned by the administrator who ran it, not their group, where Windows gives a
// new file the creator for its owner (the built-in Administrator, or UAC off). Nothing else is taken over.
func OwnFiles(dir string) error {
	for _, name := range AgentFiles {
		p := filepath.Join(dir, name)
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := notLink(p); err != nil {
			return err
		}
		if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION,
			adminsSID, nil, nil, nil); err != nil {
			return fmt.Errorf("the owner of %s: %w", p, err)
		}
	}
	return nil
}

// Secure gives a folder the agent's security (SYSTEM and the administrators only), and everything in it the
// security it inherits from there.
func Secure(dir string) error { return secureAs(dir, folderSDDL) }

// secureAs gives a folder the security given (owner and access list, nothing inherited from above).
func secureAs(dir, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil); err != nil {
		return fmt.Errorf("securing %s: %w", dir, err)
	}
	return nil
}

// CheckFolder checks the agent's folder and everything in it before the agent trusts it: none is a link, each is
// owned by SYSTEM or the administrators, and only they may do anything with it.
func CheckFolder(dir string) error {
	if err := checkOne(dir); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := checkOne(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

func checkOne(p string) error {
	if err := notLink(p); err != nil {
		return err
	}
	if err := ownedByAdmins(p, false); err != nil {
		return err
	}
	return onlyAdminsMay(p)
}

func splitPath(rel string) []string {
	var parts []string
	for rel != "" && rel != "." {
		dir, file := filepath.Split(rel)
		parts = append([]string{file}, parts...)
		rel = filepath.Clean(dir)
		if rel == "." || dir == "" {
			break
		}
	}
	return parts
}

// notLink refuses a path that is a reparse point: a junction, a symbolic link, a mount point.
func notLink(p string) error {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(name)
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%w: %s is a link", ErrFolder, p)
	}
	return nil
}

var (
	systemSID    = mustSID(windows.WinLocalSystemSid)
	adminsSID    = mustSID(windows.WinBuiltinAdministratorsSid)
	creatorOwner = mustSID(windows.WinCreatorOwnerSid)
	installerID  = func() *windows.SID {
		s, err := windows.StringToSid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464") // TrustedInstaller
		if err != nil {
			panic(err)
		}
		return s
	}()
)

func mustSID(t windows.WELL_KNOWN_SID_TYPE) *windows.SID {
	s, err := windows.CreateWellKnownSid(t)
	if err != nil {
		panic(err)
	}
	return s
}

// ownedByAdmins refuses a path owned by anyone but SYSTEM or the administrators (or TrustedInstaller, when
// orTrustedInstaller: Windows' own folders on the way).
func ownedByAdmins(p string, orTrustedInstaller bool) error {
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	if owner.Equals(systemSID) || owner.Equals(adminsSID) || orTrustedInstaller && owner.Equals(installerID) {
		return nil
	}
	return fmt.Errorf("%w: %s is owned by %s", ErrFolder, p, owner.String())
}

// onlyAdminsIn refuses an access list that lets anyone but SYSTEM and the administrators in, or has an entry of a
// kind other than plain allowing and denying ones.
func onlyAdminsIn(dacl *windows.ACL, what string) error {
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue // takes away only
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !sid.Equals(systemSID) && !sid.Equals(adminsSID) {
				return fmt.Errorf("%s lets %s in", what, sid.String())
			}
		default:
			return fmt.Errorf("%s has an access entry of kind %d", what, ace.Header.AceType)
		}
	}
	return nil
}

// onlyAdminsMay refuses a path whose security lets anyone but SYSTEM and the administrators do anything: an
// allowing entry for another account or group, or no list at all (everyone may).
func onlyAdminsMay(p string) error {
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("%w: %s has no access list", ErrFolder, p)
	}
	if dacl == nil {
		return fmt.Errorf("%w: %s lets everyone in", ErrFolder, p)
	}
	if err := onlyAdminsIn(dacl, p); err != nil {
		return fmt.Errorf("%w: %v", ErrFolder, err)
	}
	return nil
}

// Claimed is wmanager's folder (C:\ProgramData\wmanager) taken for the uninstall (v1.3, 26c): checked as
// wmanager's, so its scripts may run and it may be emptied.
type Claimed struct {
	Path  string
	Aside string // where a folder there that wasn't wmanager's was put ("": none)
}

// ClaimRoot takes wmanager's folder for the uninstall. Not there: made as wmanager makes it. One there that isn't
// wmanager's (rootIsOurs: any user may make a folder in ProgramData) is put aside, as the payload puts aside one it
// doesn't trust (Initialize-WmRoot: <folder>.untrusted-<time>, here with a random part, so nobody can make that name
// first), and a new one made. Not held open: a hold a user could keep out by holding the folder first (as found),
// where one that is wmanager's can't be renamed nor replaced by anybody else anyway.
func ClaimRoot(path string) (*Claimed, error) {
	c := &Claimed{Path: path}
	failed := func(err error) (*Claimed, error) { // where one put aside went, said with any error after
		if c.Aside != "" {
			err = fmt.Errorf("%w (the folder there before put aside as %s)", err, c.Aside)
		}
		return nil, err
	}
	for try := 0; ; try++ {
		if _, err := mkdirSecured(path, rootSDDL); err != nil {
			return failed(err)
		}
		notOurs, err := rootIsOurs(path)
		if err != nil { // not told: wmanager's own isn't put aside for it
			return failed(err)
		}
		if notOurs == nil {
			return c, nil
		}
		if try > 0 { // the folder made just now, not wmanager's: somebody is at work there
			return failed(notOurs)
		}
		var b [4]byte
		rand.Read(b[:])
		aside := fmt.Sprintf("%s.untrusted-%s-%x", path, time.Now().Format("20060102150405"), b)
		if err := os.Rename(path, aside); err != nil {
			return nil, fmt.Errorf("%v, and putting it aside: %w", notOurs, err)
		}
		c.Aside = aside
	}
}

// rootIsOurs says why the folder at the path isn't wmanager's (notOurs; nil: it is): a link or not a folder, not
// owned by SYSTEM or the administrators, or one others may change; err when it can't be told. All of it read from
// one handle of the thing at the path itself, a link not followed: checks by the path one by one could each find
// another thing there, a user's folder swapped for a link between them. The handle has no right to the folder's data
// and is closed at once, so it keeps nobody out, and nobody holding the folder keeps it out. One that is wmanager's
// can't be renamed nor replaced by anybody else after: they have no right to delete it, nor to delete in
// ProgramData what isn't theirs (its default security).
func rootIsOurs(path string) (notOurs, err error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return fmt.Errorf("%w: %s can't be read by the administrators", ErrFolder, path), nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("%w: %s is a link or not a folder", ErrFolder, path), nil
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if owner, _, err := sd.Owner(); err != nil || !owner.Equals(systemSID) && !owner.Equals(adminsSID) {
		return fmt.Errorf("%w: %s isn't owned by SYSTEM or the administrators", ErrFolder, path), nil
	}
	return othersCantChangeIn(sd, path), nil
}

// Lib is the payload's scripts in the folder (lib), when they are there and the administrators' only: none a link,
// each owned by SYSTEM, the administrators or TrustedInstaller, none others may change. "" with nil: not there; ""
// with the reason: there, not trusted (they aren't run).
func (c *Claimed) Lib() (string, error) {
	lib := filepath.Join(c.Path, "lib")
	if _, err := os.Lstat(lib); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	err := filepath.WalkDir(lib, func(p string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := notLink(p); err != nil {
			return err
		}
		if err := ownedByAdmins(p, true); err != nil {
			return err
		}
		return othersCantChange(p)
	})
	if err != nil {
		return "", fmt.Errorf("the payload's scripts aren't run: %w", err)
	}
	return lib, nil
}

// Empty empties the folder and keeps it, its security as wmanager makes it (owned by the administrators, written by
// SYSTEM and them only, read by the users: rootSDDL), set first so nobody puts anything in it on the way: one
// removed could be made again by anybody, with files in it something left behind still runs (decided 2026-12-15). A
// link in it is removed, not what it points to.
func (c *Claimed) Empty() error {
	if err := secureAs(c.Path, rootSDDL); err != nil {
		return err
	}
	entries, err := os.ReadDir(c.Path)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		errs = append(errs, os.RemoveAll(filepath.Join(c.Path, e.Name())))
	}
	return errors.Join(errs...)
}

// RemoveFolder removes the agent's folder and what is in it, unless it is a link (which would remove what it points
// to).
func RemoveFolder(dir string) error {
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err := notLink(dir); err != nil {
		return err
	}
	return os.RemoveAll(dir)
}
