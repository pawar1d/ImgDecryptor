# img-decryptor

Console decrypt/decompress/extract tool for `.img` archives produced/handled by **fastman92 IMG Console 2.2**.

Crypto/key behavior is taken from `RE/*.md` and the IDA database of `fastman92ImgConsole32.exe` (not from `IMG-Console-master`).

## Build (Windows)
Open `img-decryptor/img-decryptor.sln` in Visual Studio 2022 and build `Release|x86` (or `Release|x64`).

Optional CLI build:
```powershell
"C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe" img-decryptor.sln /t:Build /p:Configuration=Release /p:Platform=x86
```

## Run
```powershell
img-decryptor.exe "path\\to\\archive.img" --out ".\\out\\archive" --verbose
```

By default the program pauses on exit. Use `--no-pause` to disable.

## Make decrypted IMG (no extract)
Writes a new **GTA SA IMG v2** archive next to the input, with `_decrypted` suffix, containing fully decrypted+decompressed payloads.

```powershell
img-decryptor.exe "VEHICLES.img" --make-decrypted-archive
```

If some filenames exceed 24 bytes (v2 limit), use `--truncate-names` (unsafe).

## Supported formats (current)
- `fastman92_GTASA` (internal version id `4`) with per-file compression (`none/zlib/lz4`) and encryption (`none/var1/var2`)
- `IMG v3` / GTA IV (internal version id `3`) with archive-wide encryption (`none/gtaiv_aes`)

## Notes
- ZLIB decompression uses `uncompress()` from `zlib1.dll` (loaded from CWD, then next to the exe, then system paths).
- LZ4 decompression is implemented in-code (raw LZ4 block format).

## Keys
Create `keys.json` next to the exe (or pass `--keys path\\to\\keys.json`).

Start from `keys.json.example` and replace values if needed.

Accepted value formats per key:
- a 64-hex-byte string (spaces allowed), or
- an array of 32 decimal bytes (0..255).

## Flags
- `--probe`: detect + decode + validate, but do not write files
- `--make-decrypted-archive`: write `<name>_decrypted.img` (GTA SA v2), no extraction
- `--truncate-names`: allow truncating filenames for v2 output
- `--only <filename>`: process only a single entry (case-insensitive name match)
- `--debug-dump`: write intermediate buffers into `<outDir>/_debug/`
- `--overwrite`: overwrite existing output files
- `--verbose`: DEBUG logging
- `--no-pause`: do not wait for Enter on exit
