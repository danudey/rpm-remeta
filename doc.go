// Package remeta edits the metadata of existing RPM packages (name, version,
// release, epoch, summary, dependencies, ...) without rebuilding them.
//
// Only the main header is rewritten; the payload is copied byte for byte, so
// payload digests stay valid. Header digests and sizes in the signature
// header are recomputed. Any change to the header invalidates OpenPGP
// signatures: they are dropped unless a Signer is supplied, in which case the
// new header is re-signed (RSA/DSA tags for v4 packages, the OPENPGP tag for
// rpm v6 packages).
//
// Structural metadata such as architecture, OS, rpm version, payload format
// and file lists is intentionally not editable through this API.
//
//	pkg, f, err := remeta.OpenFile("foo-1.0-1.x86_64.rpm")
//	if err != nil { ... }
//	defer f.Close()
//	pkg.Set(remeta.FieldName, "foo-nightly")
//	pkg.Set(remeta.FieldVersion, "1.1")
//	pkg.SyncSelfProvides() // foo = 1.0-1  ->  foo-nightly = 1.1-1
//	dep, _ := remeta.ParseDependency("bash >= 5")
//	pkg.AddDependency(remeta.Requires, dep)
//
//	out, _ := os.Create(pkg.Filename())
//	res, err := pkg.Write(ctx, out, remeta.WriteOptions{Signer: signer /* or nil */})
//	if res.SignatureRemoved { log.Print("signature removed") }
package remeta
