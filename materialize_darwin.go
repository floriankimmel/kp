package main

/*
#include <sys/resource.h>

static int kpMaterializeOn(void) {
	return setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
		IOPOL_SCOPE_PROCESS, IOPOL_MATERIALIZE_DATALESS_FILES_ON);
}
*/
import "C"

// Databases in Dropbox / Google Drive (File Provider) can be "dataless"
// online-only placeholders. A process that inherited the materialization
// policy OFF gets EDEADLK ("resource deadlock avoided") on read instead of a
// download. Opt this process in so reading the .kdbx fetches it.
func init() {
	C.kpMaterializeOn()
}
