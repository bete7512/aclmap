// Package linuxfs reads and writes ACLs on Linux, for a program that copies
// files and uses package aclmap to translate their ACLs. Linux shows every
// ACL as an extended attribute of the file: a POSIX ACL on a local file
// system and on an NFSv3 mount, an NFSv4 ACL on an NFSv4 mount, a Windows
// security descriptor on an SMB mount. This package reads the attribute into
// an [aclmap.Source] and writes an [aclmap.Result] back.
//
// The short way is a [Plan]. The two ends are named once, and after that
// every file takes one call, by path:
//
//	plan, err := linuxfs.NewPlan(aclmap.Config{
//		From:     aclmap.NFSv4, // what the source keeps
//		To:       aclmap.POSIX, // what the destination keeps
//		Resolver: ids,          // who is who on both sides
//	})
//
//	res, err := plan.Copy(ctx, "/mnt/filer/a.txt", "/srv/data/a.txt")
//
// A program that has the files open anyway can take the steps itself, on its
// descriptors. [Probe] or [Declare] makes a [Mount], once per mount. Then
// every file takes [Mount.Read] at the source, a translation by
// [aclmap.Translator] and [Mount.Write] at the destination. On a POSIX or
// NFSv4 mount the caller gives the copy the owner and the group the result
// names before Write; a Plan does that itself.
//
// A Plan follows no symbolic link at the end of a path, and a Mount takes
// open descriptors only. The package has no code for other systems.
package linuxfs
