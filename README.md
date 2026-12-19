# UpdateElevate

UpdateElevate is a Windows self-update helper that verifies a signed installer using native Windows CNG (`bcrypt.dll` / `crypt32.dll`) and launches it elevated via the Windows Task Scheduler.

## License

Licensed under the GNU General Public License v3.0 (GPL-3.0). See [LICENSE](LICENSE) for the full text.

## Customizing Target Installer (`UpdateElevate/command.h`)

Update `UpdateElevate/command.h` before building to configure the target installer name, extension, and command-line arguments:

```c
#define NAME L"Prismatik"
#define EXT L".exe"
#define ARGS L" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART"
```

All three macros (`NAME`, `EXT`, `ARGS`) must be defined before building.

## PE Version Metadata Overrides

Default PE `VS_VERSION_INFO` metadata is defined in `UpdateElevate/version.h` (default version `0.0.0.2`, product name `UpdateElevate`).

Downstream builds and SignPath integrations can override these values in two ways:

### 1. MSBuild Properties

Pass any of the following properties to `MSBuild.exe`:

| Property | Maps To | Default |
|---|---|---|
| `UpdateElevateProductName` | `ProductName` string | `UpdateElevate` |
| `UpdateElevateProductVersion` | `ProductVersion` string | `0.0.0.2` |
| `UpdateElevateProductVersionMajor` | `PRODUCTVERSION` 1st component | `0` |
| `UpdateElevateProductVersionMinor` | `PRODUCTVERSION` 2nd component | `0` |
| `UpdateElevateProductVersionPatch` | `PRODUCTVERSION` 3rd component | `0` |
| `UpdateElevateProductVersionBuild` | `PRODUCTVERSION` 4th component | `2` |
| `UpdateElevateFileVersion` | `FileVersion` string | `0.0.0.2` |
| `UpdateElevateFileVersionMajor` | `FILEVERSION` 1st component | `0` |
| `UpdateElevateFileVersionMinor` | `FILEVERSION` 2nd component | `0` |
| `UpdateElevateFileVersionPatch` | `FILEVERSION` 3rd component | `0` |
| `UpdateElevateFileVersionBuild` | `FILEVERSION` 4th component | `2` |

All four numeric components (`Major`, `Minor`, `Patch`, `Build`) must be specified together to override the corresponding binary `PRODUCTVERSION` or `FILEVERSION` resource field.

Example:

```cmd
MSBuild.exe UpdateElevate.sln /t:Rebuild /p:Configuration=Release /p:Platform=x64 ^
  /p:UpdateElevateProductName=Prismatik ^
  /p:UpdateElevateProductVersion=5.11.2.33 ^
  /p:UpdateElevateProductVersionMajor=5 ^
  /p:UpdateElevateProductVersionMinor=11 ^
  /p:UpdateElevateProductVersionPatch=2 ^
  /p:UpdateElevateProductVersionBuild=33
```

> **Note:** MSBuild preprocessor macros do not cleanly support spaces in `ProductName`. Downstream projects whose `ProductName` contains spaces (or that also need to override `CompanyName`, `FileDescription`, or `OriginalFilename`) should customize `UpdateElevate/version.h` directly.

### 2. Customizing `UpdateElevate/version.h`

All defaults in `UpdateElevate/version.h` are `#ifndef`-guarded:

- `UE_FILEVERSION` (`0,0,0,2`)
- `UE_FILEVERSION_STR` (`"0.0.0.2"`)
- `UE_PRODUCTVERSION` (defaults to `UE_FILEVERSION`)
- `UE_PRODUCTVERSION_STR` (defaults to `UE_FILEVERSION_STR`)
- `UE_PRODUCTNAME_STR` (`"UpdateElevate"`)
- `UE_COMPANYNAME_STR` (`"Patrick Siegler"`)
- `UE_FILEDESCRIPTION_STR` (`"Automatic Self-Update Helper"`)
- `UE_ORIGINALFILENAME_STR` (`"UpdateElevate.exe"`)

## Deterministic Release Builds

`Release|x64` builds in `UpdateElevate/UpdateElevate.vcxproj` enable deterministic MSVC compiler and linker flags:

- Compiler: `/experimental:deterministic` and `"/pathmap:$(UpdateElevatePathMapRoot)=C:\src"` (where `UpdateElevatePathMapRoot` defaults to `$(MSBuildProjectDirectory)` when unset)
- Linker: `/Brepro` and `/PDBALTPATH:%_PDB%`

## Building

From a Visual Studio Developer Command Prompt (no OpenSSL dependency is required):

```cmd
MSBuild.exe UpdateElevate.sln /p:Configuration=Release /p:Platform=x64
```

The output executable is written to `x64\Release\UpdateElevate.exe`.
