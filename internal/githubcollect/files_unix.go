//go:build !windows

package githubcollect

import "os"

func reparse(os.FileInfo) bool { return false }
