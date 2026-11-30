# Fixture for rpm-remeta's tests. Regenerate with testdata/generate.sh.
Name:           remeta-fixture
Epoch:          2
Version:        1.4.2
Release:        3%{?dist}
Summary:        Test fixture for rpm-remeta
License:        MIT
Group:          Development/Tools
URL:            https://example.invalid/remeta
BugURL:         https://example.invalid/remeta/issues
Vendor:         Example Vendor
Packager:       Example Packager <packager@example.invalid>
Distribution:   Example Distribution
DistTag:        example:1

Requires:       explicitdep >= 2.0
Requires:       perl(File::Spec)
Requires:       libplain
Requires(post): /bin/sh
Provides:       remeta-compat = 1.4
Provides:       virtual-thing
Conflicts:      oldthing < 1.0
Conflicts:      badthing
Obsoletes:      remeta-old < 1.4.2
Recommends:     recommended-pkg
Suggests:       suggested-pkg >= 3
Supplements:    supplemented-pkg
Enhances:       enhanced-pkg

%description
A small package with one of every kind of metadata rpm-remeta edits:
an epoch, every dependency kind, a scriptlet, a script with an
interpreter, and a %%config file.

%prep
%build

%install
mkdir -p %{buildroot}%{_bindir} %{buildroot}%{_sysconfdir} %{buildroot}%{_datadir}/%{name}
printf '#!/bin/sh\necho remeta-fixture\n' > %{buildroot}%{_bindir}/remeta-fixture
chmod 755 %{buildroot}%{_bindir}/remeta-fixture
echo 'setting = 1' > %{buildroot}%{_sysconfdir}/remeta-fixture.conf
seq 1 2000 > %{buildroot}%{_datadir}/%{name}/data.txt

%post
true

%files
%{_bindir}/remeta-fixture
%config(noreplace) %{_sysconfdir}/remeta-fixture.conf
%{_datadir}/%{name}

%changelog
* Mon Nov 16 2026 Example Packager <packager@example.invalid> - 2:1.4.2-3
- Fixture
