param([string]$Destination = '.poc-data/backups')
$ErrorActionPreference = 'Stop'
# Stop app writes while preserving database availability for a consistent dump.
New-Item -ItemType Directory -Force -Path $Destination | Out-Null
$folder = Join-Path (Resolve-Path $Destination) (Get-Date -Format 'yyyyMMdd-HHmmss')
New-Item -ItemType Directory -Path $folder | Out-Null
docker compose stop gateway agent resource authority
if ($LASTEXITCODE -ne 0) { throw 'Unable to stop writers' }
try {
    docker compose exec -T db pg_dump -U postgres -d poc -Fc -f /tmp/poc.dump
    if ($LASTEXITCODE -ne 0) { throw 'Database dump failed' }
    docker compose cp db:/tmp/poc.dump (Join-Path $folder 'poc.dump')
    if ($LASTEXITCODE -ne 0) { throw 'Database copy failed' }
    docker compose run --rm --no-deps -v "${folder}:/backup" agent python -c "import tarfile; t=tarfile.open('/backup/agent-keys.tar','w'); t.add('/keys',arcname='keys'); t.close()"
    if ($LASTEXITCODE -ne 0) { throw 'Agent key backup failed' }
    docker compose run --rm --no-deps -v "${folder}:/backup" bootstrap python -c "import tarfile; t=tarfile.open('/backup/authorities.tar','w'); t.add('/issuer',arcname='issuer'); t.add('/transport',arcname='transport'); t.close()"
    if ($LASTEXITCODE -ne 0) { throw 'Authority backup failed' }
    Write-Output "Backup saved in $folder. Contains private keys; protect this folder."
} finally {
    docker compose start authority agent resource gateway
}
