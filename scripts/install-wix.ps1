# Install the pinned WiX 3 toolset and cargo-wix on a Windows CI runner.
if (-not (Get-Command candle.exe -ErrorAction SilentlyContinue)) {
    choco install wixtoolset --version=3.14.1.20250415 -y --no-progress
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
if (-not (Get-Command candle.exe -ErrorAction SilentlyContinue)) {
    throw 'WiX candle.exe was not found after installation.'
}
cargo install cargo-wix --version 0.3.9 --locked
exit $LASTEXITCODE
