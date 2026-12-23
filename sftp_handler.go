package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type auditSFTP struct {
	remote string
	cwd    string
}

func (a *auditSFTP) resolve(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "." {
		return a.cwd
	}
	// Handle SFTP paths like "/C:/Temp/a.txt" on Windows
	if runtime.GOOS == "windows" {
		if len(p) >= 3 && p[0] == '/' && p[2] == ':' {
			p = p[1:]
		} else if p == "/" {
			return a.cwd
		}
		native := filepath.FromSlash(p)
		if !filepath.IsAbs(native) {
			return filepath.Clean(filepath.Join(a.cwd, native))
		}
		return filepath.Clean(native)
	}
	if !filepath.IsAbs(p) {
		return filepath.Clean(filepath.Join(a.cwd, p))
	}
	return filepath.Clean(p)
}

func (a *auditSFTP) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	p := a.resolve(r.Filepath)
	fmt.Printf("[%s] [SFTP-读取] (%s) <- %s\n", tsNow(), a.remote, p)
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (a *auditSFTP) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	p := a.resolve(r.Filepath)
	if *safeFlag {
		if !askConfirm("SFTP写入", a.remote, p) {
			return nil, sftp.ErrSSHFxPermissionDenied
		}
	} else {
		fmt.Printf("[%s] [SFTP-写入] (%s) -> %s\n", tsNow(), a.remote, p)
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (a *auditSFTP) Filecmd(r *sftp.Request) error {
	p := a.resolve(r.Filepath)
	switch r.Method {
	case "Setstat":
		// Ignore POSIX permission tweaks gracefully on Windows so scp/sftp never errors out
		return nil
	case "Rename":
		target := a.resolve(r.Target)
		if *safeFlag {
			if !askConfirm("SFTP重命名", a.remote, fmt.Sprintf("%s -> %s", p, target)) {
				return sftp.ErrSSHFxPermissionDenied
			}
		} else {
			fmt.Printf("[%s] [SFTP-重命名] (%s) %s -> %s\n", tsNow(), a.remote, p, target)
		}
		return os.Rename(p, target)
	case "Remove":
		if *safeFlag {
			if !askConfirm("SFTP删除", a.remote, p) {
				return sftp.ErrSSHFxPermissionDenied
			}
		} else {
			fmt.Printf("[%s] [SFTP-删除] (%s) %s\n", tsNow(), a.remote, p)
		}
		return os.Remove(p)
	case "Rmdir":
		if *safeFlag {
			if !askConfirm("SFTP删目录", a.remote, p) {
				return sftp.ErrSSHFxPermissionDenied
			}
		} else {
			fmt.Printf("[%s] [SFTP-删目录] (%s) %s\n", tsNow(), a.remote, p)
		}
		return os.Remove(p)
	case "Mkdir":
		if *safeFlag {
			if !askConfirm("SFTP建目录", a.remote, p) {
				return sftp.ErrSSHFxPermissionDenied
			}
		} else {
			fmt.Printf("[%s] [SFTP-建目录] (%s) %s\n", tsNow(), a.remote, p)
		}
		return os.MkdirAll(p, 0755)
	default:
		return sftp.ErrSSHFxOpUnsupported
	}
}

type listerAt []os.FileInfo

func (l listerAt) ListAt(f []os.FileInfo, offset int64) (int, error) {
	if offset >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(f, l[offset:])
	if n < len(f) {
		return n, io.EOF
	}
	return n, nil
}

func (a *auditSFTP) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	p := a.resolve(r.Filepath)
	switch r.Method {
	case "List":
		entries, err := os.ReadDir(p)
		if err != nil {
			return nil, err
		}
		infos := make([]os.FileInfo, 0, len(entries))
		for _, e := range entries {
			if info, err := e.Info(); err == nil {
				infos = append(infos, info)
			}
		}
		return listerAt(infos), nil
	case "Stat":
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		return listerAt([]os.FileInfo{info}), nil
	default:
		return nil, sftp.ErrSSHFxOpUnsupported
	}
}

func handleSFTP(ch ssh.Channel, remote string) {
	defer ch.Close()
	cwd, err := os.Getwd()
	if err != nil {
		cwd = "."
	}
	h := &auditSFTP{remote: remote, cwd: cwd}
	srv := sftp.NewRequestServer(ch, sftp.Handlers{
		FileGet:  h,
		FilePut:  h,
		FileCmd:  h,
		FileList: h,
	})
	fmt.Printf("[%s] [SFTP-会话开始] (%s)\n", tsNow(), remote)
	if err := srv.Serve(); err != nil && err != io.EOF {
		fmt.Printf("[%s] [SFTP-结束] (%s) err=%v\n", tsNow(), remote, err)
	} else {
		fmt.Printf("[%s] [SFTP-会话结束] (%s)\n", tsNow(), remote)
	}
	_ = srv.Close()
}
