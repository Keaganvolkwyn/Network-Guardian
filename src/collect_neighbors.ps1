param(
    [Parameter(Mandatory=$true)]
    [int]$InterfaceIndex
)
$ErrorActionPreference = 'Stop'
$dir = Join-Path $PSScriptRoot '../data'
$output = Join-Path $dir 'live_observed.csv'
$contextPath = Join-Path $dir 'live_context.json'
$tmp = $output + '.tmp'
$ctxTmp = $contextPath + '.tmp'
try {
    foreach ($p in @($output, $contextPath, $tmp, $ctxTmp)) {
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force }
    }
    $adapter = Get-NetAdapter -InterfaceIndex $InterfaceIndex
    $config = Get-NetIPConfiguration -InterfaceIndex $InterfaceIndex
    $entries = @(Get-NetNeighbor -AddressFamily IPv4 -InterfaceIndex $InterfaceIndex | Where-Object {
        $_.State -in @('Reachable','Stale','Delay','Probe') -and
        $_.LinkLayerAddress -match '^([0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}$' -and
        $_.LinkLayerAddress -ne '00-00-00-00-00-00' -and
        $_.LinkLayerAddress -ne 'FF-FF-FF-FF-FF-FF' -and
        ([Convert]::ToInt32($_.LinkLayerAddress.Substring(0,2),16) -band 1) -eq 0
    })
    if ($entries.Count -eq 0) { Write-Warning 'No eligible network neighbours observed.'; exit 1 }
    $captured = [DateTime]::UtcNow.ToString('o')
    $devices = @($entries | ForEach-Object {
        [PSCustomObject]@{ip=$_.IPAddress; mac=$_.LinkLayerAddress.Replace('-',':').ToLower(); hostname=''; owner=''}
    })
    $devices | Export-Csv -LiteralPath $tmp -NoTypeInformation -Encoding UTF8
    $context = [ordered]@{
        captured_at=$captured
        source='Windows IPv4 neighbour table'
        interface_index=$InterfaceIndex
        interface_name=[string]$adapter.Name
        adapter_status=[string]$adapter.Status
        link_speed=[string]$adapter.LinkSpeed
        local_ipv4=@($config.IPv4Address | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
        gateways=@($config.IPv4DefaultGateway | ForEach-Object { $_.NextHop } | Where-Object { $_ })
        dns_servers=@($config.DNSServer | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ })
        observation_sha256=(Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash.ToLower()
        neighbours=@($entries | ForEach-Object {
            [ordered]@{ip=$_.IPAddress; mac=$_.LinkLayerAddress.Replace('-',':').ToLower(); state=[string]$_.State}
        })
    }
    $context | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ctxTmp -Encoding UTF8
    Move-Item -LiteralPath $ctxTmp -Destination $contextPath
    Move-Item -LiteralPath $tmp -Destination $output
    Write-Host 'NETWORK GUARDIAN - LIVE COLLECTION'
    Write-Host "Records observed: $($devices.Count)"
    Write-Host "Collection time: $captured"
    Write-Host 'Status: Collection complete'
    exit 0
} catch {
    foreach ($p in @($output,$contextPath,$tmp,$ctxTmp)) {
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
    }
    Write-Warning 'Collection failed. Check the selected interface and local permissions.'
    exit 1
}
