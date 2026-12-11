#!/usr/bin/env python3
"""Build the pinned OpenSSL helper for the native CBOM-Lens release target."""

import argparse
import hashlib
import io
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile


VERSION = "4.1.1"
SHA256 = "cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62"
SOURCE_NAME = f"openssl-{VERSION}"
SOURCE_URL = f"https://github.com/openssl/openssl/releases/download/{SOURCE_NAME}/{SOURCE_NAME}.tar.gz"
SCRIPTS = Path(__file__).resolve().parent
PAYLOAD = SCRIPTS.parent / "internal/bundledopenssl/payload"
CONFIGURE_TARGET = {
    ("Linux", "amd64"): "linux-x86_64",
    ("Linux", "arm64"): "linux-aarch64",
    ("Darwin", "amd64"): "darwin64-x86_64-cc",
    ("Darwin", "arm64"): "darwin64-arm64-cc",
    ("Windows", "amd64"): "VC-WIN64A",
    ("Windows", "arm64"): "VC-WIN64-ARM",
}


def native_platform():
    system = platform.system()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(machine)
    if (system, arch) not in CONFIGURE_TARGET:
        raise SystemExit(f"unsupported OpenSSL build host: {system} {machine}")
    return system, arch


def fetch_source(work_dir, local_archive):
    archive = local_archive
    if archive is None:
        archive = work_dir / f"{SOURCE_NAME}.tar.gz"
        subprocess.run(
            ["curl", "--fail", "--location", "--silent", "--show-error", "--retry", "2",
             "--max-time", "120", "--proto", "=https", "--proto-redir", "=https",
             "--output", archive, SOURCE_URL],
            check=True,
        )
    contents = archive.read_bytes()
    if hashlib.sha256(contents).hexdigest() != SHA256:
        raise SystemExit(f"SHA-256 mismatch for {archive}")
    with io.BytesIO(contents) as verified, tarfile.open(fileobj=verified, mode="r:gz") as source:
        source.extractall(work_dir, filter="data")
    return work_dir / SOURCE_NAME


def windows_build_environment(environment, arch):
    installer = Path(environment["PROGRAMFILES(X86)"]) / "Microsoft Visual Studio/Installer/vswhere.exe"
    vs_install = subprocess.check_output(
        [installer, "-latest", "-products", "*", "-property", "installationPath"], text=True,
    ).strip()
    if not vs_install:
        raise SystemExit("Visual Studio Build Tools were not found")
    developer_prompt = Path(vs_install) / "Common7/Tools/VsDevCmd.bat"
    command = f'call "{developer_prompt}" -no_logo -arch={arch} -host_arch={arch} > nul && set'
    environment_text = subprocess.check_output(
        f'cmd.exe /d /u /s /c "{command}"', env=environment, encoding="utf-16-le",
    )
    return {
        key.upper(): value
        for line in environment_text.splitlines()
        if line and not line.startswith("=")
        for key, _, value in [line.partition("=")]
    }


def build(source, system, arch):
    environment = dict(os.environ)
    environment.pop("LDFLAGS", None)
    # Keep deprecated TLS groups available for probing legacy endpoints.
    flags = ["no-shared", "no-module", "no-engine", "no-tests", "enable-tls-deprecated-ec"]
    if system == "Windows":
        environment = windows_build_environment(environment, arch)
        flags.append("no-asm")
        make = shutil.which("nmake", path=environment["PATH"])
        if not make:
            raise SystemExit("Visual Studio nmake was not found")
        build_args = [make, "/NOLOGO", "/S", "build_sw"]
    else:
        if system == "Linux":
            flags.append("-static")
        jobs = max(1, min(os.cpu_count() or 1, 8))
        build_args = ["make", "-s", "-j", str(jobs), "build_sw"]
    perl = shutil.which("perl", path=environment.get("PATH"))
    if not perl:
        raise SystemExit("Perl was not found")
    subprocess.run(
        [perl, "Configure", CONFIGURE_TARGET[system, arch], *flags],
        cwd=source, env=environment, check=True,
    )
    subprocess.run(build_args, cwd=source, env=environment, check=True)
    helper = source / "apps" / ("openssl.exe" if system == "Windows" else "openssl")
    verify_runtime(helper, system, arch, environment)
    return helper


def verify_runtime(helper, system, arch, environment):
    if system == "Linux":
        headers = subprocess.check_output(["readelf", "-Wld", helper], text=True)
        if "INTERP" in headers or "(NEEDED)" in headers:
            raise SystemExit("OpenSSL must be a static ELF executable")
    elif system == "Darwin":
        dependencies = subprocess.check_output(["otool", "-L", helper], text=True).splitlines()[1:]
        if any(not entry.strip().startswith(("/usr/lib/", "/System/Library/")) for entry in dependencies):
            raise SystemExit("OpenSSL links to a library outside macOS system directories")
    else:
        dumpbin = shutil.which("dumpbin", path=environment["PATH"])
        if not dumpbin:
            raise SystemExit("Visual Studio dumpbin was not found")
        details = subprocess.check_output([dumpbin, "/HEADERS", "/DEPENDENTS", helper], env=environment, text=True)
        machine = {"amd64": "8664", "arm64": "AA64"}[arch]
        if not re.search(rf"(?im)^\s*{machine}\s+machine\b", details):
            raise SystemExit(f"OpenSSL is not a native Windows {arch} executable")
        if re.search(r"(?i)\b(libcrypto|libssl|vcruntime|msvcp)[\w-]*\.dll", details):
            raise SystemExit("OpenSSL links to external OpenSSL or Visual C++ libraries")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-archive", type=Path, help="use a cached copy of the pinned source")
    args = parser.parse_args()
    system, arch = native_platform()

    with tempfile.TemporaryDirectory(prefix="lens-openssl-") as temp_dir:
        source = fetch_source(Path(temp_dir), args.source_archive)
        helper = build(source, system, arch)
        PAYLOAD.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(helper, PAYLOAD / "openssl.bin")
        notices = (source / "LICENSE.txt").read_bytes()
        if system == "Linux":
            notices += b"\n\nmusl libc\n========\n\n" + (SCRIPTS / "licenses/musl.txt").read_bytes()
        (PAYLOAD / "LICENSE.txt").write_bytes(notices)
    print(f"Bundled OpenSSL {VERSION} for {system}/{arch}")


if __name__ == "__main__":
    main()
