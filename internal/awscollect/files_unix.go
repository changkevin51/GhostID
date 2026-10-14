//go:build !windows

package awscollect

import "os"

func reparse(os.FileInfo) bool { return false }
