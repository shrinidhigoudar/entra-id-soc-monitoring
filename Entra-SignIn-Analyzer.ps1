
param(
    [Parameter(Mandatory = $true)]
    [string]$CsvPath,

    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory,

    [string[]]$PrivilegedAccounts = @()
)

$ErrorActionPreference = "Stop"

Write-Host "`n=== Microsoft Entra ID SOC Detection Analyzer ===" -ForegroundColor Cyan

# Validate input file
if (-not (Test-Path -LiteralPath $CsvPath -PathType Leaf)) {
    throw "CSV file not found: $CsvPath"
}

if (-not (Test-Path -LiteralPath $OutputDirectory)) {
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
}

# Read CSV and handle duplicate column names
$lines = Get-Content -Path $CsvPath

if ($lines.Count -lt 2) {
    throw "CSV contains no sign-in records."
}

$headers = $lines[0].Trim('"') -split '","'
$headers = $headers | ForEach-Object { $_.Trim('"') }

$seen = @{}

for ($i = 0; $i -lt $headers.Count; $i++) {
    $name = $headers[$i]

    if ($seen.ContainsKey($name)) {
        $seen[$name]++
        $headers[$i] = "$name ($($seen[$name]))"
    }
    else {
        $seen[$name] = 1
    }
}

# Validate required CSV columns
$requiredColumns = @(
    "Username",
    "Status",
    "Date (UTC)",
    "Correlation ID",
    "Sign-in error code",
    "IP address"
)

$missingColumns = @(
    $requiredColumns | Where-Object { $_ -notin $headers }
)

if ($missingColumns.Count -gt 0) {
    throw "CSV is missing required columns: $($missingColumns -join ', ')"
}

$data = @(
    Get-Content -Path $CsvPath |
    Select-Object -Skip 1 |
    ConvertFrom-Csv -Header $headers
)

if ($data.Count -eq 0) {
    throw "CSV contains no sign-in records."
}

Write-Host "Imported records: $($data.Count)" -ForegroundColor Green

# Identify privileged accounts internally
$privilegedSet = @{}

foreach ($account in $PrivilegedAccounts) {
    if (-not [string]::IsNullOrWhiteSpace($account)) {
        $privilegedSet[$account.ToLowerInvariant()] = $true
    }
}

# Map account identities to generic display names
$accountMap = @{}
$accountCounter = 1

foreach ($user in ($data.Username | Sort-Object -Unique)) {
    if ($user) {
        $accountMap[$user] = "User-{0:D2}" -f $accountCounter
        $accountCounter++
    }
}

# Separate event types
$failed = @($data | Where-Object { $_.Status -eq "Failure" })
$success = @($data | Where-Object { $_.Status -eq "Success" })

# Detection 1: Failure followed by success within five minutes
$correlationResults = foreach ($failure in $failed) {

    $failureTime = [datetime]::Parse(
        $failure."Date (UTC)"
    ).ToUniversalTime()

    $matchingSuccess = @(
        $success | Where-Object {
            $successTime = [datetime]::Parse(
                $_."Date (UTC)"
            ).ToUniversalTime()

            $_."Correlation ID" -eq $failure."Correlation ID" -and
            $successTime -ge $failureTime -and
            $successTime -le $failureTime.AddMinutes(5)
        }
    )

    [PSCustomObject]@{
        Username = $accountMap[$failure.Username]
        FailureTime = $failure."Date (UTC)"
        ErrorCode = $failure."Sign-in error code"
        IPAddress = "REDACTED"
        CorrelationID = "REDACTED"
        CorrelatedSuccess = ($matchingSuccess.Count -gt 0)
        SuccessTime = ($matchingSuccess | Select-Object -First 1)."Date (UTC)"
        PrivilegedAccount = $privilegedSet.ContainsKey($failure.Username.ToLowerInvariant())
    }
}

Write-Host "`n=== Detection 1: Failure / Success Correlation ===" -ForegroundColor Yellow

$correlationResults | Format-Table Username, ErrorCode, CorrelatedSuccess, PrivilegedAccount -AutoSize

# Detection 2: Rolling five-minute repeated failure detection
$repeatedFailureResults = @(
    $failed |
    Group-Object { "$($_.Username)|$($_.'IP address')" } |
    ForEach-Object {

        $events = @(
            $_.Group | Sort-Object {
                [datetime]::Parse($_."Date (UTC)").ToUniversalTime()
            }
        )

        $maxCount = 0
        $windowStart = $null
        $windowEnd = $null

        for ($i = 0; $i -lt $events.Count; $i++) {

            $startTime = [datetime]::Parse(
                $events[$i]."Date (UTC)"
            ).ToUniversalTime()

            $count = 0
            $lastTime = $null

            for ($j = $i; $j -lt $events.Count; $j++) {

                $eventTime = [datetime]::Parse(
                    $events[$j]."Date (UTC)"
                ).ToUniversalTime()

                if ($eventTime -le $startTime.AddMinutes(5)) {
                    $count++
                    $lastTime = $eventTime
                }
                else {
                    break
                }
            }

            if ($count -gt $maxCount) {
                $maxCount = $count
                $windowStart = $startTime
                $windowEnd = $lastTime
            }
        }

        $firstEvent = $events[0]
        $originalUsername = $firstEvent.Username

        $isPrivileged = $privilegedSet.ContainsKey(
            $originalUsername.ToLowerInvariant()
        )

        $thresholdMet = $maxCount -ge 5

        $priority = if ($thresholdMet -and $isPrivileged) {
            "HIGH"
        }
        elseif ($thresholdMet) {
            "MEDIUM"
        }
        elseif ($isPrivileged) {
            "MEDIUM"
        }
        else {
            "LOW"
        }

        [PSCustomObject]@{
            Username = $accountMap[$originalUsername]
            IPAddress = "REDACTED"
            TotalFailures = $events.Count
            MaxFailuresIn5Minutes = $maxCount
            WindowStartUTC = $windowStart.ToString("yyyy-MM-dd HH:mm:ss")
            WindowEndUTC = $windowEnd.ToString("yyyy-MM-dd HH:mm:ss")
            ThresholdMet = $thresholdMet
            PrivilegedAccount = $isPrivileged
            Priority = $priority
        }
    }
)

Write-Host "`n=== Detection 2: Rolling Five-Minute Failure Detection ===" -ForegroundColor Yellow

$repeatedFailureResults | Format-Table Username, TotalFailures, MaxFailuresIn5Minutes, ThresholdMet, Priority -AutoSize

# Export sanitized reports
$correlationPath = Join-Path $OutputDirectory "Entra-SignIn-Correlation-Results.csv"
$repeatedPath = Join-Path $OutputDirectory "Entra-Repeated-Failure-Results.csv"

$correlationResults | Export-Csv -Path $correlationPath
$repeatedFailureResults | Export-Csv -Path $repeatedPath

# Summary
$correlatedCount = @(
    $correlationResults | Where-Object { $_.CorrelatedSuccess }
).Count

$uncorrelatedCount = @(
    $correlationResults | Where-Object { -not $_.CorrelatedSuccess }
).Count

$thresholdCount = @(
    $repeatedFailureResults | Where-Object { $_.ThresholdMet }
).Count

$highPriorityCount = @(
    $repeatedFailureResults | Where-Object { $_.Priority -eq "HIGH" }
).Count

Write-Host "`n=== SOC Analysis Summary ===" -ForegroundColor Cyan
Write-Host "Total events: $($data.Count)"
Write-Host "Failed events: $($failed.Count)"
Write-Host "Successful events: $($success.Count)"
Write-Host "Correlated failures: $correlatedCount"
Write-Host "Uncorrelated failures: $uncorrelatedCount"
Write-Host "Groups meeting five-minute threshold: $thresholdCount"
Write-Host "High-priority groups: $highPriorityCount"

Write-Host "`nAnalysis complete." -ForegroundColor Green
Write-Host "Sanitized correlation report: $correlationPath"
Write-Host "Sanitized repeated failure report: $repeatedPath"
