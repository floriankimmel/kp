package main

/*
#cgo LDFLAGS: -framework CoreGraphics -framework CoreFoundation
#include <CoreGraphics/CoreGraphics.h>

static int kpScreenLocked(void) {
	CFDictionaryRef d = CGSessionCopyCurrentDictionary();
	if (!d) return 0;
	CFBooleanRef v = CFDictionaryGetValue(d, CFSTR("CGSSessionScreenIsLocked"));
	int locked = v && CFBooleanGetValue(v);
	CFRelease(d);
	return locked;
}
*/
import "C"

// screenLocked reports whether the login session shows the lock screen.
func screenLocked() bool { return C.kpScreenLocked() != 0 }
