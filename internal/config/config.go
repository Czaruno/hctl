package config

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

var (
	lockMapMu sync.Mutex
	lockMap   = map[string]*sync.Mutex{}
)

func inProcessLock(name string) *sync.Mutex {
	lockMapMu.Lock()
	defer lockMapMu.Unlock()
	m, ok := lockMap[name]
	if !ok {
		m = &sync.Mutex{}
		lockMap[name] = m
	}
	return m
}

func ConfigDir() (string, error) {
	if v := os.Getenv("HCTL_CONFIG_DIR"); v != "" {
		return v, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "hctl"), nil
}

func CacheDir() (string, error) {
	if v := os.Getenv("HCTL_CACHE_DIR"); v != "" {
		return v, nil
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "hctl"), nil
}

func ServicePath(service string) (string, error) {
	dir, err := ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, service+".json"), nil
}

func CachePath(name string) (string, error) {
	dir, err := CacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}

func Exists(service string) bool {
	p, err := ServicePath(service)
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

func Load(service string, dst any) error {
	p, err := ServicePath(service)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}

// LoadOptional loads a service config if present; returns nil when the file does not exist,
// and returns an error if the file exists but cannot be read or parsed.
func LoadOptional(service string, dst any) error {
	err := Load(service, dst)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func Save(service string, src any) error {
	p, err := ServicePath(service)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(src, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(p, append(b, '\n'), 0o600, 0o700)
}

func SaveCacheBytes(name string, data []byte) error {
	p, err := CachePath(name)
	if err != nil {
		return err
	}
	return WriteFileAtomic(p, data, 0o600, 0o700)
}

func LoadCacheBytes(name string) ([]byte, error) {
	p, err := CachePath(name)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

func SaveCacheJSON(name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return SaveCacheBytes(name, append(b, '\n'))
}

func LoadCacheJSON(name string, dst any) error {
	b, err := LoadCacheBytes(name)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}

// WriteFileAtomic writes data to a temp file in the same directory and renames it into place.
func WriteFileAtomic(path string, data []byte, filePerm, dirPerm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(filePerm); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// WithLock acquires an exclusive lock (both in-process mutex and cross-process flock) for the given lock name.
func WithLock(name string, fn func() error) error {
	m := inProcessLock(name)
	m.Lock()
	defer m.Unlock()

	dir, err := ConfigDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	lockPath := filepath.Join(dir, "."+name+".lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	return fn()
}

// ResolveSecret resolves op:// 1Password references via the `op` CLI when present.
func ResolveSecret(val string) (string, error) {
	val = strings.TrimSpace(val)
	if !strings.HasPrefix(val, "op://") {
		return val, nil
	}
	out, err := exec.Command("op", "read", val).Output()
	if err != nil {
		return "", fmt.Errorf("resolve 1Password reference %s: %w", val, err)
	}
	return strings.TrimSpace(string(out)), nil
}

func EnvOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// NewUUID returns a random RFC 4122 v4 UUID string.
func NewUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// LocalSubnetPrefix returns the local IPv4 /24 prefix (e.g. "192.168.1").
func LocalSubnetPrefix() string {
	if conn, err := net.Dial("udp", "1.1.1.1:80"); err == nil {
		defer conn.Close()
		if ip := conn.LocalAddr().(*net.UDPAddr).IP.To4(); ip != nil {
			return fmt.Sprintf("%d.%d.%d", ip[0], ip[1], ip[2])
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if strings.HasPrefix(iface.Name, "tailscale") || strings.HasPrefix(iface.Name, "docker") || strings.HasPrefix(iface.Name, "podman") || strings.HasPrefix(iface.Name, "br-") {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				if v4 := ipnet.IP.To4(); v4 != nil && !v4.IsLoopback() {
					return fmt.Sprintf("%d.%d.%d", v4[0], v4[1], v4[2])
				}
			}
		}
	}
	return ""
}

// ExtractAvahiTXT extracts key=value from an avahi-browse -p TXT field.
func ExtractAvahiTXT(txt, key string) string {
	needle := `"` + key + `=`
	idx := strings.Index(txt, needle)
	if idx < 0 {
		return ""
	}
	rest := txt[idx+len(needle):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		return rest
	}
	return rest[:end]
}

// UnescapeAvahi decodes decimal \NNN escapes emitted by avahi-browse -p.
func UnescapeAvahi(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.Atoi(s[i+1 : i+4]); err == nil && n >= 0 && n < 128 {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func PromptLine(prompt, defaultVal string) (string, error) {
	if defaultVal != "" {
		fmt.Fprintf(os.Stderr, "%s [%s]: ", prompt, defaultVal)
	} else {
		fmt.Fprintf(os.Stderr, "%s: ", prompt)
	}
	r := bufio.NewReader(os.Stdin)
	line, err := r.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return defaultVal, nil
	}
	return line, nil
}

func PromptPassword(prompt string) (string, error) {
	fmt.Fprintf(os.Stderr, "%s: ", prompt)
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		r := bufio.NewReader(os.Stdin)
		line, rerr := r.ReadString('\n')
		if rerr != nil && len(line) == 0 {
			return "", rerr
		}
		return strings.TrimSpace(line), nil
	}
	defer tty.Close()

	sttyOff := exec.Command("stty", "-echo")
	sttyOff.Stdin = tty
	_ = sttyOff.Run()
	defer func() {
		sttyOn := exec.Command("stty", "echo")
		sttyOn.Stdin = tty
		_ = sttyOn.Run()
		fmt.Fprintln(os.Stderr)
	}()

	r := bufio.NewReader(tty)
	line, err := r.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", errors.New("cancelled")
	}
	return strings.TrimSpace(line), nil
}
