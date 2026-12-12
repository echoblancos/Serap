from __future__ import annotations

import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

COMPANY_POOL = [
    "Northwind Systems",
    "Contoso Software",
    "Fabrikam Services",
    "Adventure Works Networks",
    "Litware Research Ltd.",
    "Woodgrove Infrastructure",
    "Treyarc Holdings",
    "Blue Yonder Analytics",
]

PRODUCT_POOL = [
    "Enterprise Config Agent",
    "Workstation Audit Tool",
    "Policy Deployment Helper",
    "System Health Reporter",
    "Directory Services Probe",
    "Compliance Snapshot Utility",
    "Workload Telemetry Client",
    "Managed Device Diagnostics",
]

DESCRIPTION_POOL = [
    "Collects host configuration for central reporting.",
    "Runs scheduled compliance baselines.",
    "Reports device health to the management console.",
    "Diagnoses enterprise directory connectivity.",
    "Executes pre-approved workstation audits.",
    "Measures baseline compliance against policy.",
]

MANIFEST = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="{product_token}" version="{file_ver_dotted}" processorArchitecture="amd64"/>
  <description>{description}</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <!-- Windows 7 -->
      <supportedOS Id="{{35138b9a-5d96-4fbd-8e2d-a2440225f93a}}"/>
      <!-- Windows 8 -->
      <supportedOS Id="{{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}}"/>
      <!-- Windows 8.1 -->
      <supportedOS Id="{{1f676c76-80e1-4239-95bb-83d0f6d0da78}}"/>
      <!-- Windows 10 / 11 -->
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
    </application>
  </compatibility>
</assembly>
"""

def _plan(seed: int) -> dict:
    rng = random.Random(seed ^ 0xA55A_5AA5_5AA5_A55A)
    company = rng.choice(COMPANY_POOL)
    product = rng.choice(PRODUCT_POOL)
    desc = rng.choice(DESCRIPTION_POOL)

    ver = (
        rng.randint(2, 11),
        rng.randint(0, 9),
        rng.randint(100, 9999),
        rng.randint(0, 65535),
    )
    year = rng.randint(2022, 2024)
    internal = (
        "".join(rng.choices("abcdefghijklmnopqrstuvwxyz", k=rng.randint(6, 10)))
    )
    return {
        "company": company,
        "product": product,
        "product_token": product.replace(" ", "."),
        "description": desc,
        "ver": ver,
        "file_ver_dotted": "{}.{}.{}.{}".format(*ver),
        "year": year,
        "internal_name": internal,
    }

def _rc(plan: dict) -> str:
    v = plan["ver"]
    comma_ver = "{}, {}, {}, {}".format(*v)
    return f"""#include <winver.h>

1 VERSIONINFO
FILEVERSION    {comma_ver}
PRODUCTVERSION {comma_ver}
FILEFLAGSMASK  0x3fL
FILEFLAGS      0x0L
FILEOS         0x40004L
FILETYPE       0x1L
FILESUBTYPE    0x0L
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName",      "{plan['company']}"
      VALUE "FileDescription",  "{plan['description']}"
      VALUE "FileVersion",      "{plan['file_ver_dotted']}"
      VALUE "InternalName",     "{plan['internal_name']}"
      VALUE "LegalCopyright",   "\\251 {plan['year']} {plan['company']}. All rights reserved."
      VALUE "OriginalFilename", "{plan['internal_name']}.exe"
      VALUE "ProductName",      "{plan['product']}"
      VALUE "ProductVersion",   "{plan['file_ver_dotted']}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END

1 24 "{plan['internal_name']}.manifest"
"""

def build_resource(out_dir: str, seed: int) -> str:

    windres = shutil.which("x86_64-w64-mingw32-windres") or shutil.which("windres")
    if not windres:
        print("[!] windres not found; skipping VERSIONINFO.", file=sys.stderr)
        return ""

    plan = _plan(seed)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rc_path = out / f"{plan['internal_name']}.rc"
    manifest_path = out / f"{plan['internal_name']}.manifest"
    obj_path = out / f"{plan['internal_name']}.res.o"

    rc_path.write_text(_rc(plan))
    manifest_path.write_text(MANIFEST.format(**plan))

    r = subprocess.run(
        [
            windres,
            "-I", str(out),
            "-O", "coff",
            "-i", str(rc_path),
            "-o", str(obj_path),
        ],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        print("[!] windres failed:", file=sys.stderr)
        print(r.stdout, file=sys.stderr)
        print(r.stderr, file=sys.stderr)
        return ""

    try:
        rc_path.unlink()
        manifest_path.unlink()
    except OSError:
        pass
    return str(obj_path)

if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--seed", type=lambda s: int(s, 0), default=0)
    a = ap.parse_args()
    path = build_resource(a.out, a.seed)
    print(path or "no resource built")
