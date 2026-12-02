# Builds Qorvaxis as ONE self-contained .exe (no .NET install needed on the target PC).
# Output: publish\win-x64\Qorvaxis.exe
dotnet publish src/Qorvaxis.App -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
    -o publish/win-x64
Write-Host "`nDone: publish\win-x64\Qorvaxis.exe" -ForegroundColor Cyan
