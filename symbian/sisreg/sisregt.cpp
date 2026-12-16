// SPDX-License-Identifier: Apache-2.0
// sisregt.cpp -- SISREGT.EXE 0xE0009006: the read set of the 2010 SIS registry through the 2010 sisregistryclient.dll
// and SISREG.EXE (docs apps/store.md ST9). Run it after NEOINST installed X-plore (0xA0000BCD) and Frozen Bubble
// (0xA0002AAA); it prints every value and "sisregt: N ok, M failed" (RDebug), and exits with the number of failures.
// Built by NeoSymbian/build as a C++-only EXE: rust/exes.txt `SISREGT.EXE 0xE0009006 - rust/sisregt.cpp
// libs=sisregistryclient`, with this file copied to rust/.
#include <e32base.h>
#include <e32debug.h>
#include <swi/sisregistrysession.h>
#include <swi/sisregistryentry.h>
#include <swi/sisregistrypackage.h>

using namespace Swi;

template <class T> static void ResetAndDestroy(TAny* aArray)
	{
	static_cast<RPointerArray<T>*>(aArray)->ResetAndDestroy();
	}

template <class T> static void CleanupResetAndDestroyPushL(RPointerArray<T>& aArray)
	{
	CleanupStack::PushL(TCleanupItem(&ResetAndDestroy<T>, &aArray));
	}

static TInt gOk;
static TInt gFailed;

static void Check(TBool aOk, const char* aWhat, TInt aGot)
	{
	if (aOk)
		++gOk;
	else
		++gFailed;
	RDebug::Printf("sisregt: %s %s (%d)", aOk ? "ok  " : "FAIL", aWhat, aGot);
	}

static void Entry(RSisRegistrySession& aSession, TUid aUid)
	{
	RSisRegistryEntry e;
	TInt r = e.Open(aSession, aUid);
	Check(r == KErrNone, "open by UID", r);
	if (r != KErrNone)
		return;
	CleanupClosePushL(e);
	Check(e.UidL() == aUid, "UidL", e.UidL().iUid);
	HBufC* name = e.PackageNameL();
	CleanupStack::PushL(name);
	HBufC* vendor = e.UniqueVendorNameL();
	CleanupStack::PushL(vendor);
	HBufC* local = e.LocalizedVendorNameL();
	CleanupStack::PushL(local);
	RDebug::Print(_L("sisregt: 0x%08x name \"%S\" vendor \"%S\" localized \"%S\""), aUid.iUid, name, vendor, local);
	Check(name->Length() > 0 && vendor->Length() > 0, "names", name->Length());
	TVersion v = e.VersionL();
	RDebug::Printf("sisregt: version %d.%d.%d", v.iMajor, v.iMinor, v.iBuild);
	Check(v.iMajor || v.iMinor || v.iBuild, "VersionL", v.iMajor);
	Check(e.LanguageL() == ELangEnglish, "LanguageL", e.LanguageL());
	Check(!e.IsInRomL() && !e.IsAugmentationL() && !e.PreInstalledL(), "not ROM, augmentation or preinstalled", 0);
	TChar drive = e.SelectedDriveL();
	TUint drives = e.InstalledDrivesL();
	RDebug::Printf("sisregt: selected drive %c, installed drives 0x%x", TUint(drive), drives);
	Check(drives & (1u << (TUint(drive) - 'A')), "the selected drive is installed", drives);
	Check(e.IsPresentL(), "IsPresentL", 0);
	TInt64 size = e.SizeL();
	Check(size > 0, "SizeL", I64LOW(size));
	RArray<TUid> sids;
	CleanupClosePushL(sids);
	e.SidsL(sids);
	Check(sids.Count() > 0, "SidsL", sids.Count());
	for (TInt i = 0; i < sids.Count(); ++i)
		{
		TUid sid = sids[i];
		Check(aSession.IsSidPresentL(sid), "IsSidPresentL", sid.iUid);
		TFileName exe;
		aSession.SidToFileNameL(sid, exe);
		RDebug::Print(_L("sisregt: SID 0x%08x is %S"), sid.iUid, &exe);
		CSisRegistryPackage* p = aSession.SidToPackageL(sid);
		Check(p->Uid() == aUid, "SidToPackageL", p->Uid().iUid);
		delete p;
		}
	CleanupStack::PopAndDestroy(&sids);
	RPointerArray<HBufC> files;
	CleanupResetAndDestroyPushL(files);
	e.FilesL(files);
	Check(files.Count() > 0, "FilesL", files.Count());
	for (TInt i = 0; i < files.Count(); ++i)
		RDebug::Print(_L("sisregt:   %S"), files[i]);
	CleanupStack::PopAndDestroy(&files);
	Check(e.AugmentationsNumberL() == 0, "AugmentationsNumberL", e.AugmentationsNumberL());
	Check(e.PropertyL(1) == KErrNotFound, "PropertyL", e.PropertyL(1));
	Check(e.RemovableL(), "RemovableL", 0);
	CSisRegistryPackage* p = e.PackageL();
	Check(p->Uid() == aUid && p->Name() == *name && p->Vendor() == *vendor, "PackageL", p->Uid().iUid);
	// the same package opened by its name and vendor, then by the package itself
	RSisRegistryEntry byName;
	r = byName.Open(aSession, *name, *vendor);
	Check(r == KErrNone && byName.UidL() == aUid, "open by name and vendor", r);
	byName.Close();
	RSisRegistryEntry byPackage;
	r = byPackage.OpenL(aSession, *p);
	Check(r == KErrNone && byPackage.UidL() == aUid, "open by package", r);
	byPackage.Close();
	delete p;
	CleanupStack::PopAndDestroy(4, &e);	// local, vendor, name, e
	}

static void RunL()
	{
	RSisRegistrySession s;
	User::LeaveIfError(s.Connect());
	CleanupClosePushL(s);
	const TUid xplore = {0xA0000BCD};
	const TUid bubble = {0xA0002AAA};
	RArray<TUid> uids;
	CleanupClosePushL(uids);
	s.InstalledUidsL(uids);
	Check(uids.Find(xplore) >= 0 && uids.Find(bubble) >= 0, "InstalledUidsL", uids.Count());
	CleanupStack::PopAndDestroy(&uids);
	RPointerArray<CSisRegistryPackage> packages;
	CleanupResetAndDestroyPushL(packages);
	s.InstalledPackagesL(packages);
	Check(packages.Count() >= 2, "InstalledPackagesL", packages.Count());
	packages.ResetAndDestroy();
	s.RemovablePackagesL(packages);
	Check(packages.Count() >= 2, "RemovablePackagesL", packages.Count());
	CleanupStack::PopAndDestroy(&packages);
	Check(s.IsInstalledL(xplore) && s.IsInstalledL(bubble), "IsInstalledL", 0);
	const TUid nothing = {0x12345678};
	Check(!s.IsInstalledL(nothing), "IsInstalledL of an unknown UID", 0);
	RSisRegistryEntry e;
	TInt r = e.Open(s, nothing);
	Check(r == KErrNotFound, "open an unknown UID", r);
	Entry(s, xplore);
	Entry(s, bubble);
	CleanupStack::PopAndDestroy(&s);
	}

GLDEF_C TInt E32Main()
	{
	CTrapCleanup* cleanup = CTrapCleanup::New();
	if (!cleanup)
		return KErrNoMemory;
	TRAPD(err, RunL());
	Check(err == KErrNone, "no leave", err);
	RDebug::Printf("sisregt: %d ok, %d failed", gOk, gFailed);
	delete cleanup;
	return gFailed;
	}
