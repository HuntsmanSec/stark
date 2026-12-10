"""Print a PyInstaller version resource for the Windows build.

Code-signing services (SignPath Foundation) require every signed file to carry the product
name and version. Usage: python scripts/win_version_info.py > version.txt
"""
import re
from pathlib import Path

src = (Path(__file__).resolve().parent.parent / "stark" / "__init__.py").read_text()
version = re.search(r'__version__ = "(\d+)\.(\d+)\.(\d+)"', src)
if not version:
    raise SystemExit("stark/__init__.py has no X.Y.Z version")
nums = tuple(int(x) for x in version.groups()) + (0,)
ver = ".".join(version.groups())
strings = {
    "CompanyName": "HuntsmanSec",
    "FileDescription": "S.T.A.R.K - Security Threat Assessment and Reputation Kit",
    "FileVersion": ver,
    "InternalName": "stark",
    "LegalCopyright": "MIT License, HuntsmanSec",
    "OriginalFilename": "stark-windows-x64.exe",
    "ProductName": "S.T.A.R.K",
    "ProductVersion": ver,
}
table = ",\n          ".join(f"StringStruct({k!r}, {v!r})" for k, v in strings.items())
print(f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={nums}, prodvers={nums}, mask=0x3f, flags=0x0, OS=0x40004,
                    fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
          {table}])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)""")
